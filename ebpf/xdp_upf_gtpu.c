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
 * Per the Stage A Phase 1 handoff: this was PDR/FAR-only (no QER/TFT) with
 * SGi routed with no NAT, and normal Linux FIB/neighbor resolution used
 * rather than reimplementing routing (bpf_fib_lookup + redirect, matching
 * vectorcore-sgw's ebpf/xdp_sgw_gtpu.c pattern). Stage B Phase 7 adds
 * per-rule QER-driven behavior compiled from PFCP QER state
 * (internal/dataplane/bpf.Compiler, internal/upf/pfcpserver): a gate
 * check (drop when the QER's Gate Status is CLOSED), per-QCI DSCP marking
 * — on the outer GTP-U transport header (TS 29.244 §8.2.12 Transport
 * Level Marking, downlink only — there is no outer header on the uplink
 * SGi-egress side) and on the packet the UPF actually forwards in each
 * direction otherwise (the decapsulated subscriber packet on uplink; the
 * still-visible inner subscriber IP header on downlink, after growing room
 * for the new outer headers) — and a per-rule MBR token-bucket policer.
 * The MBR token bucket is a per-CPU-imprecise approximation (see
 * refill_and_take's comment) — an engineering tradeoff, not a spec value;
 * only the QER's MBR *value* (kbps) is spec-derived (TS 29.244 §8.2.8),
 * the bucket/burst mechanics are this project's own implementation choice
 * (documented in docs/compliance/phase7-local-pcc-policy.md, not cited to
 * any 3GPP table per rule C16).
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

/*
 * QER-derived fields (Stage B Phase 7), same shape reused on both
 * upf_ul_value and upf_dl_value: gate_open governs the QER's Gate Status
 * (TS 29.244 §8.2.7); dscp_enabled/dscp_value is per-rule Transport Level
 * Marking / QCI-driven marking (§8.2.12, and UPF-local inner marking with
 * no wire IE — see the file header comment); mbr_kbps is the QER's MBR
 * (§8.2.8) with mbr_kbps=0 meaning no MBR enforcement (unlimited); the
 * tb_* fields are this rule's own token-bucket policer state, refilled
 * and drained by refill_and_take (not part of the PFCP-signaled QER
 * value itself).
 */
struct upf_qer_state {
    __u8   gate_open;
    __u8   dscp_enabled;
    __u8   dscp_value;   /* 0-63 */
    __u8   _pad;
    __u32  mbr_kbps;      /* 0 = unlimited */
    __u64  tb_tokens;     /* bytes currently available */
    __u64  tb_last_ns;    /* bpf_ktime_get_ns() at last refill */
};

struct upf_ul_value {
    __u8  action;
    __u8  _pad[3];
    __be32 ue_ip;       /* expected inner source IP, for anti-spoofing */
    __u32 counter_id;
    struct upf_qer_state qer;
};

/*
 * Stage B Phase 8 (dedicated bearers + TFT/SDF classification):
 * upf_dl_key gained remote_port/protocol so more than one downlink rule
 * can exist for the same UE IP — one per bearer. remote_port/protocol=0
 * is the default bearer's catch-all entry (no TFT — matches TS 24.008's
 * "create new TFT" not being present on the default bearer at all); a
 * dedicated bearer's entry carries the single-packet-filter TFT's
 * protocol/remote-port values (internal/gtpv2/tft — this project's
 * documented scope cut: exactly one component pair, not a general
 * classifier). handle_downlink below does a specific-then-wildcard
 * two-stage lookup, since a plain BPF_MAP_TYPE_HASH has no wildcard/LPM
 * matching of its own.
 */
struct upf_dl_key {
    __be32 ue_ip;        /* destination IP to match */
    __be16 remote_port;  /* 0 = wildcard (default bearer) */
    __u8   protocol;     /* 0 = wildcard (default bearer); IPPROTO_* otherwise */
    __u8   _pad;
};

struct upf_dl_value {
    __u8   action;
    __u8   _pad[3];
    __be32 sgw_teid_be; /* downlink TEID, already network byte order */
    __be32 sgw_ip;      /* SGW-U tunnel address (outer dst) */
    __be32 local_ip;    /* this UPF's own S5/S8-U address (outer src) */
    __u32  counter_id;
    struct upf_qer_state qer;      /* outer (transport) marking + MBR policing */
    __u8   inner_dscp_enabled;
    __u8   inner_dscp_value;       /* 0-63 */
    __u8   _pad2[2];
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

/* TB_BURST_MS is this project's own token-bucket burst-window choice (not
 * a 3GPP-defined value — rule C16 does not apply to it, only to the MBR
 * kbps value itself, which is PFCP-signaled). */
#define TB_BURST_MS 100u

/*
 * qer_allow: Gate Status + MBR token-bucket check for one QER-governed
 * rule. Mutates q in place (token bucket state lives in the same HASH map
 * value the rule itself is stored in — no separate allocator/map needed).
 * Concurrent packets for the same rule on different CPUs can race on this
 * update (lost token accounting), which makes the bucket an approximation
 * under concurrent load, not an exact per-rule rate limiter — an accepted
 * engineering tradeoff for a first policing implementation, not a
 * correctness bug in the PFCP/QER model itself (the QER's MBR value is
 * still applied; only the fairness of concurrent enforcement is
 * approximate).
 */
static __always_inline int qer_allow(struct upf_qer_state *q, __u64 pkt_len)
{
    if (!q->gate_open)
        return 0;
    if (q->mbr_kbps == 0)
        return 1; /* no MBR IE was set: unlimited */

    __u64 rate_bps = (__u64)q->mbr_kbps * 1000ULL / 8ULL; /* bytes/sec */
    __u64 cap = rate_bps * (__u64)TB_BURST_MS / 1000ULL;
    if (cap < pkt_len)
        cap = pkt_len; /* always allow at least one packet through */

    __u64 now = bpf_ktime_get_ns();
    __u64 tokens = q->tb_tokens;
    if (q->tb_last_ns == 0) {
        tokens = cap; /* first packet on this rule: start full */
    } else if (now > q->tb_last_ns) {
        __u64 delta_ns = now - q->tb_last_ns;
        __u64 add = (rate_bps * delta_ns) / 1000000000ULL;
        tokens += add;
        if (tokens > cap)
            tokens = cap;
    }
    q->tb_last_ns = now;

    if (tokens < pkt_len) {
        q->tb_tokens = tokens;
        return 0;
    }
    q->tb_tokens = tokens - pkt_len;
    return 1;
}

/* apply_dscp: rewrite ip's DSCP field per TS 29.244 §8.2.12's ECN-preserving
 * rule ("the original ECN bits... are not changed"), then fix up the IPv4
 * header checksum. Caller is responsible for bounds-checking ip already. */
static __always_inline void apply_dscp(struct iphdr *ip, __u8 dscp)
{
    ip->tos = (__u8)(((dscp & 0x3F) << 2) | (ip->tos & 0x03));
    ip->check = 0;
    ip->check = ipv4_csum(ip, sizeof(struct iphdr));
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

    /* QER: Gate Status + MBR policing (Stage B Phase 7). */
    if (!qer_allow(&val->qer, orig_len))
        return XDP_DROP;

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

    /* QER-driven marking (Stage B Phase 7): on uplink there is only one IP
     * header (the decapsulated subscriber packet itself), so this is both
     * "the packet's own marking" and this direction's only marking point
     * — see the file header comment. Applied before the FIB lookup so
     * routing sees the packet's final DSCP. */
    if (val->qer.dscp_enabled)
        apply_dscp(new_ip, val->qer.dscp_value);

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

    /*
     * TFT-driven classification (Stage B Phase 8): try the dedicated
     * bearer's specific (ue_ip, protocol, remote_port) entry first — for
     * TCP/UDP, the source port octets sit at the same offset (0) in both
     * header shapes, so one unified read covers this package's supported
     * filter (protocol identifier + single remote port, see
     * internal/gtpv2/tft) without needing a per-protocol header struct.
     * Falls back to the default bearer's wildcard (0,0) entry — this is
     * intentionally not a full stateful/multi-component TFT matcher (see
     * this file's header comment and docs/compliance/phase8-dedicated-bearers-tft.md).
     */
    struct upf_dl_key key = { .ue_ip = ip->daddr };
    if (ip->protocol == IPPROTO_UDP || ip->protocol == IPPROTO_TCP) {
        if (data + ETH_HLEN + ip_hdr_len + 4 <= data_end) {
            __be16 *sport_be = data + ETH_HLEN + ip_hdr_len;
            key.protocol = ip->protocol;
            key.remote_port = *sport_be;
        }
    }
    struct upf_dl_value *val = bpf_map_lookup_elem(&upf_dl_map, &key);
    if (!val && (key.protocol != 0 || key.remote_port != 0)) {
        struct upf_dl_key wildcard = { .ue_ip = ip->daddr };
        val = bpf_map_lookup_elem(&upf_dl_map, &wildcard);
    }
    if (!val)
        return XDP_PASS; /* not our subscriber: leave it alone */
    if (val->action == ACTION_DROP)
        return XDP_DROP;
    if (val->action != ACTION_FORWARD)
        return XDP_PASS;

    __u64 orig_len = (__u64)(data_end - data);

    /* QER: Gate Status + MBR policing (Stage B Phase 7). */
    if (!qer_allow(&val->qer, orig_len))
        return XDP_DROP;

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

    /* Outer transport-level marking (TS 29.244 §8.2.12): a per-rule QER
     * value (Stage B Phase 7, QCI-driven) takes precedence over the
     * flat/global fallback (Stage A Phase 4), so a session with no
     * QER-level marking configured keeps the old global behavior exactly. */
    __u8 tos = 0;
    if (val->qer.dscp_enabled)
        tos = (__u8)((val->qer.dscp_value & 0x3f) << 2);
    else if (cfg && cfg->dscp_enabled)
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

    /* Inner (subscriber payload) marking (Stage B Phase 7): 3GPP defines
     * no Sxb wire IE for this — see the file header comment — it is
     * UPF-local behavior driven by the same per-rule QER/QCI config as
     * the outer marking above, applied to the original T-PDU that now
     * immediately follows the new outer headers. */
    if (val->inner_dscp_enabled) {
        if (data + OUTER_HDR_LEN + (int)sizeof(struct iphdr) <= data_end) {
            struct iphdr *inner_ip = data + OUTER_HDR_LEN;
            apply_dscp(inner_ip, val->inner_dscp_value);
        }
    }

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
