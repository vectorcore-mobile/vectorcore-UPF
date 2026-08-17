/*
 * XDP GTP-U uplink decapsulation / downlink encapsulation for the UPF.
 *
 * Attaches to both the S5/S8-U interface (GTP-U toward the SGW-U) and the
 * SGi interface (plain routed IPv4 toward the core/Internet). The same
 * program handles both directions by content: a UDP/2152 GTP-U G-PDU frame
 * is treated as uplink (decap + route via FIB toward SGi); any other IPv4
 * frame whose destination matches a known UE IP is treated as downlink
 * (encap + route via FIB toward the SGW-U). This also correctly supports a
 * single shared NIC deployment, since the branch is content-based, not
 * interface-based.
 *
 * Per the Stage A Phase 1 handoff: this is PDR/FAR-only (no QER/TFT — Stage
 * B), SGi is routed with no NAT, and normal Linux FIB/neighbor resolution
 * is used rather than reimplementing routing (bpf_fib_lookup + redirect,
 * matching vectorcore-sgw's ebpf/xdp_sgw_gtpu.c pattern).
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/stddef.h>

#include "headers/gtpu.h"
#include "headers/csum.h"

#define ACTION_FORWARD  1
#define ACTION_DROP     2

#define UPF_AF_INET  2

#define GTP_HDR_LEN     8u   /* mandatory 8-byte GTP-U header, S/E/PN=0 only (see below) */
#define OUTER_HDR_LEN   (ETH_HLEN + (int)sizeof(struct iphdr) + (int)sizeof(struct udphdr) + (int)GTP_HDR_LEN)

struct upf_ul_key {
    __u32 teid;
};

struct upf_ul_value {
    __u8  action;
    __u8  _pad[3];
    __be32 ue_ip;       /* expected inner source IP, for anti-spoofing */
    __u32 counter_id;
};

struct upf_dl_key {
    __be32 ue_ip;       /* destination IP to match */
};

struct upf_dl_value {
    __u8   action;
    __u8   _pad[3];
    __be32 sgw_teid_be; /* downlink TEID, already network byte order */
    __be32 sgw_ip;      /* SGW-U tunnel address (outer dst) */
    __be32 local_ip;    /* this UPF's own S5/S8-U address (outer src) */
    __u32  counter_id;
};

struct upf_config {
    __u8 unknown_teid_drop; /* 0 = pass (punt to kernel stack), 1 = drop */
    __u8 dscp_enabled;
    __u8 dscp_value;        /* 0-63, applied to the outer IP header on encap */
    __u8 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct upf_ul_key);
    __type(value, struct upf_ul_value);
    __uint(max_entries, 65536);
} upf_ul_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct upf_dl_key);
    __type(value, struct upf_dl_value);
    __uint(max_entries, 65536);
} upf_dl_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __type(key, __u32);
    __type(value, struct upf_rule_stats);
    __uint(max_entries, 65536);
} upf_rule_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct upf_config);
    __uint(max_entries, 1);
} upf_config_map SEC(".maps");

static __always_inline struct upf_config *get_config(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&upf_config_map, &key);
}

static __always_inline void bump_stats(__u32 counter_id, __u64 len)
{
    struct upf_rule_stats *st = bpf_map_lookup_elem(&upf_rule_stats, &counter_id);
    if (st) {
        st->packets++;
        st->bytes += len;
    }
}

/*
 * handle_uplink: parses a candidate GTP-U G-PDU arriving from the S5/S8-U
 * side. Returns XDP_PASS if the frame is not a fast-pathable G-PDU (so the
 * caller falls through to the downlink check / normal stack), otherwise
 * returns a final XDP verdict.
 */
static __always_inline int handle_uplink(struct xdp_md *ctx, int *handled)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    *handled = 0;
    if (data + ETH_HLEN + sizeof(struct iphdr) > data_end)
        return XDP_PASS;

    struct ethhdr *eth = data;
    struct iphdr *ip = data + ETH_HLEN;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;
    if (ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    __u32 ip_hdr_len = (__u32)ip->ihl * 4;
    if (ip_hdr_len != sizeof(struct iphdr))
        return XDP_PASS; /* IP options: not fast-pathed, matches vectorcore-sgw */
    if (ip->frag_off & bpf_htons(0x3FFF))
        return XDP_PASS; /* fragmented: not fast-pathed */

    if (data + ETH_HLEN + ip_hdr_len + sizeof(struct udphdr) + GTP_HDR_LEN > data_end)
        return XDP_PASS;

    struct udphdr *udp = data + ETH_HLEN + ip_hdr_len;
    if (udp->dest != bpf_htons(GTP_UDP_PORT))
        return XDP_PASS;

    struct gtpuhdr *gtp = (void *)udp + sizeof(struct udphdr);
    __u8 flags = gtp->flags;
    if ((flags & GTP_VPTMASK) != GTP_VPTVAL)
        return XDP_PASS;
    if (gtp->message_type != GTPU_G_PDU)
        return XDP_PASS;
    /* S/E/PN would extend the header past the 8-byte mandatory form (TS
     * 29.281 §5.1 NOTE 4); handling that variable-length optional-field
     * group is out of scope for this phase's fast path (see
     * docs/compliance/phase4-xdp-ebpf-dataplane.md) — punt to the normal
     * stack rather than mis-decapsulate. */
    if (flags & (GTP_E_FLAG | GTP_S_FLAG | GTP_PN_FLAG))
        return XDP_PASS;

    /* This is a fast-pathable G-PDU: every return from here on is final. */
    *handled = 1;

    __u32 inner_off = ETH_HLEN + ip_hdr_len + sizeof(struct udphdr) + GTP_HDR_LEN;
    if (data + inner_off + sizeof(struct iphdr) > data_end)
        return XDP_PASS; /* truncated inner packet: safe fallback */

    struct iphdr *inner_ip = data + inner_off;

    struct upf_ul_key key = { .teid = bpf_ntohl(gtp->teid) };
    struct upf_ul_value *val = bpf_map_lookup_elem(&upf_ul_map, &key);
    if (!val) {
        struct upf_config *cfg = get_config();
        if (cfg && cfg->unknown_teid_drop)
            return XDP_DROP;
        return XDP_PASS;
    }
    if (val->action == ACTION_DROP)
        return XDP_DROP;
    if (val->action != ACTION_FORWARD)
        return XDP_PASS;

    /* Anti-spoofing: the decapsulated packet's source IP must match the
     * UE IP bound to this uplink TEID. */
    if (inner_ip->saddr != val->ue_ip)
        return XDP_DROP;

    __u64 orig_len = (__u64)(data_end - data);

    /* Strip everything through the GTP-U header (Eth+IP+UDP+GTPU), landing
     * exactly at the start of the untouched inner IP packet (the T-PDU is
     * carried unchanged per TS 29.281 §7.2.1's "G-PDU... carries the
     * original packet"). Then grow back room for a fresh Ethernet header. */
    if (bpf_xdp_adjust_head(ctx, (int)inner_off))
        return XDP_DROP;
    if (bpf_xdp_adjust_head(ctx, -ETH_HLEN))
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (data + ETH_HLEN + sizeof(struct iphdr) > data_end)
        return XDP_DROP;

    struct iphdr *new_ip = data + ETH_HLEN;

    struct bpf_fib_lookup fib = {};
    fib.family = UPF_AF_INET;
    fib.tos = new_ip->tos;
    fib.l4_protocol = new_ip->protocol;
    fib.tot_len = bpf_ntohs(new_ip->tot_len);
    fib.ipv4_src = new_ip->saddr;
    fib.ipv4_dst = new_ip->daddr;
    fib.ifindex = ctx->ingress_ifindex;

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return XDP_DROP; /* can't route the decapsulated packet safely */
    if (fib.ifindex == ctx->ingress_ifindex)
        return XDP_DROP; /* loop guard */

    struct ethhdr *new_eth = data;
    __builtin_memcpy(new_eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(new_eth->h_dest, fib.dmac, ETH_ALEN);
    new_eth->h_proto = bpf_htons(ETH_P_IP);

    bump_stats(val->counter_id, orig_len);
    return bpf_redirect(fib.ifindex, 0);
}

/*
 * handle_downlink: a plain IPv4 frame arriving from the SGi side, destined
 * to a known UE IP. Encapsulates it in GTP-U toward the bound SGW-U F-TEID.
 */
static __always_inline int handle_downlink(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (data + ETH_HLEN + sizeof(struct iphdr) > data_end)
        return XDP_PASS;

    struct ethhdr *eth = data;
    struct iphdr *ip = data + ETH_HLEN;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    __u32 ip_hdr_len = (__u32)ip->ihl * 4;
    if (ip_hdr_len != sizeof(struct iphdr))
        return XDP_PASS;

    struct upf_dl_key key = { .ue_ip = ip->daddr };
    struct upf_dl_value *val = bpf_map_lookup_elem(&upf_dl_map, &key);
    if (!val)
        return XDP_PASS; /* not our subscriber: leave it alone */
    if (val->action == ACTION_DROP)
        return XDP_DROP;
    if (val->action != ACTION_FORWARD)
        return XDP_PASS;

    struct upf_config *cfg = get_config();

    /* Resolve the outer route toward the SGW-U before mutating the packet:
     * bpf_fib_lookup needs concrete src/dst, which we already know from the
     * rule, not from (yet-unwritten) packet headers. */
    struct bpf_fib_lookup fib = {};
    fib.family = UPF_AF_INET;
    fib.l4_protocol = IPPROTO_UDP;
    fib.ipv4_src = val->local_ip;
    fib.ipv4_dst = val->sgw_ip;
    fib.ifindex = ctx->ingress_ifindex;

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return XDP_DROP; /* can't reach the SGW-U: nothing safe to fall back to */
    if (fib.ifindex == ctx->ingress_ifindex)
        return XDP_DROP; /* loop guard */

    __u64 orig_len = (__u64)(data_end - data);
    __u32 inner_len = (__u32)(data_end - (data + ETH_HLEN)); /* T-PDU length, Eth stripped */

    if (bpf_xdp_adjust_head(ctx, ETH_HLEN))
        return XDP_DROP;
    if (bpf_xdp_adjust_head(ctx, -OUTER_HDR_LEN))
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (data + OUTER_HDR_LEN > data_end)
        return XDP_DROP;

    struct ethhdr *new_eth = data;
    struct iphdr *new_ip = data + ETH_HLEN;
    struct udphdr *new_udp = (void *)new_ip + sizeof(struct iphdr);
    struct gtpuhdr *new_gtp = (void *)new_udp + sizeof(struct udphdr);

    __builtin_memcpy(new_eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(new_eth->h_dest, fib.dmac, ETH_ALEN);
    new_eth->h_proto = bpf_htons(ETH_P_IP);

    __u8 tos = 0;
    if (cfg && cfg->dscp_enabled)
        tos = (__u8)((cfg->dscp_value & 0x3f) << 2);

    new_ip->version = 4;
    new_ip->ihl = 5;
    new_ip->tos = tos;
    new_ip->tot_len = bpf_htons((__u16)(sizeof(struct iphdr) + sizeof(struct udphdr) + GTP_HDR_LEN + inner_len));
    new_ip->id = 0;
    new_ip->frag_off = 0;
    new_ip->ttl = 64;
    new_ip->protocol = IPPROTO_UDP;
    new_ip->check = 0;
    new_ip->saddr = val->local_ip;
    new_ip->daddr = val->sgw_ip;
    new_ip->check = ipv4_csum(new_ip, sizeof(struct iphdr));

    new_udp->source = bpf_htons(GTP_UDP_PORT);
    new_udp->dest = bpf_htons(GTP_UDP_PORT);
    new_udp->len = bpf_htons((__u16)(sizeof(struct udphdr) + GTP_HDR_LEN + inner_len));
    new_udp->check = 0; /* valid for IPv4 per RFC 768 */

    new_gtp->flags = GTP_VERSION_VAL | GTP_PT_FLAG;
    new_gtp->message_type = GTPU_G_PDU;
    new_gtp->message_length = bpf_htons((__u16)inner_len);
    new_gtp->teid = val->sgw_teid_be;

    bump_stats(val->counter_id, orig_len);
    return bpf_redirect(fib.ifindex, 0);
}

SEC("xdp")
int xdp_upf_gtpu_func(struct xdp_md *ctx)
{
    int handled = 0;
    int verdict = handle_uplink(ctx, &handled);
    if (handled)
        return verdict;
    return handle_downlink(ctx);
}

char __license[] SEC("license") = "GPL";
