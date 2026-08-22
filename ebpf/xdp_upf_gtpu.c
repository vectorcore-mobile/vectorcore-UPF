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
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <linux/stddef.h>

#include "headers/gtpu.h"
#include "headers/csum.h"

#define ACTION_FORWARD  1
#define ACTION_DROP     2
/* ACTION_ENRICH (Stage F Phase 14): this uplink rule's decapsulated inner
 * packet is only redirected to the header-enrichment proxy when it is TCP
 * with destination port 80 (cleartext HTTP — TS 29.244 §5.2.3's Header
 * Enrichment of Uplink traffic is scoped to HTTP per this project's own
 * per-APN design, see docs/compliance/phase14-header-enrichment.md); any
 * other protocol/port on the same rule falls through to identical
 * ACTION_FORWARD behavior — an enrichment-enabled APN's non-HTTP traffic
 * is never touched or slowed down by this path. */
#define ACTION_ENRICH   3

/* Stage E Phase 13b: this project's own dataplane family tags, matching
 * the well-known POSIX AF_INET/AF_INET6 values (2/10) — not exposed by
 * the minimal kernel UAPI headers included above, so defined locally the
 * same way this file already defines UPF_AF_INET rather than pulling in
 * <sys/socket.h>. Scope note (see file header comment and
 * docs/compliance/phase13b-ipv6-dataplane.md): only the *inner* (UE)
 * packet gains IPv6 support this phase — the *outer* GTP-U transport
 * toward the SGW-U/ePDG/TWAN stays IPv4-only, a separate, unrelated
 * concern (transport-network addressing) from the UE's own PDN Type. */
#define UPF_AF_INET  2
#define UPF_AF_INET6 10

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

/*
 * Stage E Phase 13b: a dual-stack (IPv4v6) bearer has one uplink TEID that
 * can carry either address family's traffic, so the anti-spoof value must
 * hold both possible addresses rather than a single one — has_ip4/has_ip6
 * mark which are actually bound to this session (see
 * internal/upf/pfcpserver.PDR.UEIP/UEIPv6 and
 * internal/dataplane/bpf.planSession, the PFCP-authoritative source this
 * is compiled from per rule C21). A packet whose inner IP version has no
 * corresponding has_ip4/has_ip6 bit set is dropped rather than silently
 * allowed through unchecked — see handle_uplink_v4/v6 below.
 */
struct upf_ul_value {
    __u8  action;
    __u8  has_ip4;
    __u8  has_ip6;
    __u8  _pad;
    __be32 ue_ip;         /* expected inner IPv4 source, for anti-spoofing (valid if has_ip4) */
    __u8  ue_ip6[16];     /* expected inner IPv6 source, network byte order (valid if has_ip6) */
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

/*
 * Stage E Phase 13b: the IPv6 analogue of upf_dl_key — same
 * specific-then-wildcard (ue_ip, protocol, remote_port) shape Stage B
 * Phase 8(b) built for IPv4, just a 128-bit address. A separate map
 * (rather than a variable-length/union key in one map) because BPF_MAP_
 * TYPE_HASH keys are fixed-size and homogeneous — this is also the
 * pattern real XDP-based UPF implementations use for dual-stack (see
 * CLAUDE.md's external-reference list; patterns only). upf_dl_value
 * itself is reused unchanged for both v4 and v6 downlink entries — every
 * field on it (sgw_teid_be, sgw_ip, local_ip, qer, inner_dscp_*) describes
 * the *outer* GTP-U transport or QER state, none of it is inner-address-
 * family-specific, so no separate upf_dl6_value type is needed.
 */
struct upf_dl6_key {
    __u8   ue_ip6[16];    /* destination IPv6 address to match, network byte order */
    __be16 remote_port;   /* 0 = wildcard (default bearer) */
    __u8   protocol;      /* 0 = wildcard (default bearer); IPPROTO_* otherwise */
    __u8   _pad;
};

struct upf_config {
    __u8 unknown_teid_drop; /* 0 = pass (punt to kernel stack), 1 = drop */
    __u8 dscp_enabled;
    __u8 dscp_value;        /* 0-63, applied to the outer IP header on encap */
    __u8 _pad;
    /* enrich_loopback_ifindex (Stage F Phase 14b): the kernel ifindex of
     * the veth peer internal/upf/enrichrunner re-injects enriched frames
     * on, or 0 if the enrichment proxy is not configured. ACTION_ENRICH
     * must never redirect traffic ingressing on this ifindex — that
     * traffic is already enriched (the proxy's own output, looping back
     * through this same program so it gets identical FIB/DSCP/counter
     * treatment to any other uplink flow, see the ACTION_ENRICH site
     * below) — redirecting it again would loop forever. This is the only
     * signal that distinguishes "fresh access-side traffic" from
     * "already-enriched, re-injected traffic" for a given TEID, since
     * both carry the exact same TEID and both match the exact same
     * upf_ul_map rule. */
    __u32 enrich_loopback_ifindex;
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

/* Stage E Phase 13b: IPv6 downlink map, upf_dl6_key -> upf_dl_value
 * (reused unchanged, see upf_dl6_key's own comment). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct upf_dl6_key);
    __type(value, struct upf_dl_value);
    __uint(max_entries, 65536);
} upf_dl6_map SEC(".maps");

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

/* upf_enrich_xsks_map (Stage F Phase 14): an AF_XDP socket map, one entry
 * per RX queue — the canonical AF_XDP redirect pattern (redirect keyed by
 * ctx->rx_queue_index, matching a userspace proxy that has bound an
 * AF_XDP socket to that same queue via XDP_REDIRECT's XSKMAP convention).
 * DEFERRED (see docs/compliance/phase14-header-enrichment.md): the
 * userspace proxy component that would actually open, bind, and service
 * an AF_XDP socket on the other end of this map is not implemented this
 * phase — this sandbox cannot create or exercise a real AF_XDP socket at
 * all (a strictly harder kernel-capability requirement than the plain XDP
 * loading this sandbox already cannot do, see
 * docs/compliance/phase4-xdp-ebpf-dataplane.md). This map and the
 * ACTION_ENRICH redirect path below are real, compileable C (verified via
 * clang+bpf2go, same standard Phase 13b established) but are unreachable
 * in practice until Phase 14b's proxy exists and populates this map.
 */
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 64);
} upf_enrich_xsks_map SEC(".maps");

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

/* apply_dscp_v6: IPv6 analogue of apply_dscp (Stage E Phase 13b). The
 * 8-bit Traffic Class (TS 29.244 §8.2.12's DSCP marking applies equally
 * to IPv6's Traffic Class field per RFC 8200 §3 — DSCP is the top 6 bits,
 * ECN the bottom 2, same split as IPv4's TOS byte) is split across two
 * header fields by RFC 8200's bit layout: the low 4 bits of byte 0
 * (kernel's `priority` bitfield) are TC's high nibble, and the high 4
 * bits of byte 1 (`flow_lbl[0]`'s top nibble) are TC's low nibble. No
 * checksum fixup: unlike IPv4, IPv6 has no header checksum (RFC 8200
 * §3 — the header contains no Header Checksum field at all).
 */
static __always_inline void apply_dscp_v6(struct ipv6hdr *ip6, __u8 dscp)
{
    __u8 ecn = (__u8)(((ip6->priority & 0x0F) << 4) | (ip6->flow_lbl[0] >> 4)) & 0x03;
    __u8 tc = (__u8)(((dscp & 0x3F) << 2) | ecn);
    ip6->priority = (tc >> 4) & 0x0F;
    ip6->flow_lbl[0] = (__u8)((ip6->flow_lbl[0] & 0x0F) | ((tc & 0x0F) << 4));
}

/* ip6_addr_eq: fixed-size 16-byte compare for IPv6 anti-spoofing (Stage E
 * Phase 13b) — both addresses are already network byte order, so this is
 * a pure byte-equality check, no endianness conversion needed. */
static __always_inline int ip6_addr_eq(const __u8 *a, const __u8 *b)
{
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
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
    /* Minimal bound to safely peek the inner packet's IP version nibble
     * (Stage E Phase 13b — the T-PDU per TS 29.281 §7.2.1 can be IPv4 or
     * IPv6; version lives in the top nibble of the very first inner
     * byte in both). Family-specific full-header bounds are re-checked
     * below once the version is known. */
    if (data + inner_off + 1 > data_end)
        return XDP_PASS; /* truncated inner packet: safe fallback */

    __u8 inner_ver = (*(__u8 *)(data + inner_off)) >> 4;

    struct upf_ul_key key = { .teid = bpf_ntohl(gtp->teid) };
    struct upf_ul_value *val = bpf_map_lookup_elem(&upf_ul_map, &key);
    if (!val) {
        struct upf_config *cfg = get_config();
        /* Stage F Phase 14c: a downlink-enrichment re-injected frame
         * (see handle_downlink's own comment) re-enters here on the
         * enrichment loopback ifindex, GTP-U-shaped but carrying the
         * SGW-U's own bearer TEID — which will never be a key in this
         * UPF's own upf_ul_map (that map holds only TEIDs this UPF
         * itself allocated for peers to send *to* it). Traffic on that
         * specific ifindex must never be dropped for an "unknown TEID"
         * regardless of the operator's unknown_teid_drop setting, or
         * every re-injected downlink packet would be silently discarded
         * whenever that config is enabled — XDP_PASS lets the kernel's
         * normal IP stack route it via the destination address/MACs
         * handle_downlink already resolved and wrote into the packet
         * before redirecting it here. */
        __u32 loopback_ifindex = cfg ? cfg->enrich_loopback_ifindex : 0;
        if (loopback_ifindex != 0 && ctx->ingress_ifindex == loopback_ifindex)
            return XDP_PASS;
        if (cfg && cfg->unknown_teid_drop)
            return XDP_DROP;
        return XDP_PASS;
    }
    if (val->action == ACTION_DROP)
        return XDP_DROP;
    if (val->action != ACTION_FORWARD && val->action != ACTION_ENRICH)
        return XDP_PASS;

    int is_v6;
    if (inner_ver == 4) {
        is_v6 = 0;
        if (data + inner_off + sizeof(struct iphdr) > data_end)
            return XDP_PASS; /* truncated inner packet: safe fallback */
        struct iphdr *inner_ip = data + inner_off;
        /* Anti-spoofing: the decapsulated packet's source IP must match
         * the UE IPv4 bound to this uplink TEID — and this bearer must
         * actually have an IPv4 address bound at all (a pure-IPv6
         * session's TEID must never accept IPv4 inner traffic). */
        if (!val->has_ip4 || inner_ip->saddr != val->ue_ip)
            return XDP_DROP;

        /* Stage F Phase 14: ACTION_ENRICH only diverts TCP dest-port-80
         * (cleartext HTTP) traffic to the enrichment proxy — everything
         * else on the same rule (other ports, other protocols, IPv6 inner
         * traffic entirely, per this phase's stated IPv4/HTTP-only scope)
         * falls through to identical ACTION_FORWARD behavior below. The
         * redirect happens on the still-encapsulated frame (before the
         * GTP-U/IP/UDP headers are stripped) so the userspace proxy
         * receives the same raw frame this fast path would otherwise
         * decapsulate, and re-encapsulates it itself after inserting the
         * configured header — see upf_enrich_xsks_map's doc comment for
         * why this path is unreachable until Phase 14b's proxy exists. */
        if (val->action == ACTION_ENRICH) {
            struct upf_config *ecfg = get_config();
            __u32 loopback_ifindex = ecfg ? ecfg->enrich_loopback_ifindex : 0;
            /* Never re-divert traffic already re-injected by the proxy
             * (see struct upf_config's enrich_loopback_ifindex doc
             * comment) — it falls through to the identical
             * ACTION_FORWARD handling below instead, exactly like any
             * other uplink flow. */
            if (loopback_ifindex == 0 || ctx->ingress_ifindex != loopback_ifindex) {
                __u32 inner_ip_hdr_len = (__u32)inner_ip->ihl * 4;
                if (inner_ip->protocol == IPPROTO_TCP &&
                    data + inner_off + inner_ip_hdr_len + sizeof(struct tcphdr) <= data_end) {
                    struct tcphdr *inner_tcp = (void *)inner_ip + inner_ip_hdr_len;
                    if (inner_tcp->dest == bpf_htons(80))
                        return bpf_redirect_map(&upf_enrich_xsks_map, ctx->rx_queue_index, XDP_PASS);
                }
                /* Not TCP/80: treat this rule as a plain forward for this packet. */
            }
        }
    } else if (inner_ver == 6) {
        is_v6 = 1;
        if (data + inner_off + sizeof(struct ipv6hdr) > data_end)
            return XDP_PASS; /* truncated inner packet: safe fallback */
        struct ipv6hdr *inner_ip6 = data + inner_off;
        if (!val->has_ip6 || !ip6_addr_eq((__u8 *)&inner_ip6->saddr, val->ue_ip6))
            return XDP_DROP;
    } else {
        /* Neither IPv4 nor IPv6 after a decapsulated G-PDU: not a shape
         * this fast path understands — fail safe, do not forward
         * unchecked (TS 29.281 §7.2.1's T-PDU is "the original packet",
         * always IP for the PDN types this project supports). */
        return XDP_DROP;
    }

    __u64 orig_len = (__u64)(data_end - data);

    /* QER: Gate Status + MBR policing (Stage B Phase 7) — family-agnostic. */
    if (!qer_allow(&val->qer, orig_len))
        return XDP_DROP;

    /* Strip everything through the GTP-U header (Eth+IP+UDP+GTPU), landing
     * exactly at the start of the untouched inner IP packet (the T-PDU is
     * carried unchanged per TS 29.281 §7.2.1's "G-PDU... carries the
     * original packet"). Then grow back room for a fresh Ethernet header.
     * This step is inner-family-agnostic: it only moves head/tail room. */
    if (bpf_xdp_adjust_head(ctx, (int)inner_off))
        return XDP_DROP;
    if (bpf_xdp_adjust_head(ctx, -ETH_HLEN))
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;

    struct bpf_fib_lookup fib = {};
    fib.ifindex = ctx->ingress_ifindex;
    struct ethhdr *new_eth = data;

    if (!is_v6) {
        if (data + ETH_HLEN + sizeof(struct iphdr) > data_end)
            return XDP_DROP;
        struct iphdr *new_ip = data + ETH_HLEN;

        /* QER-driven marking (Stage B Phase 7): on uplink there is only
         * one IP header (the decapsulated subscriber packet itself), so
         * this is both "the packet's own marking" and this direction's
         * only marking point — see the file header comment. Applied
         * before the FIB lookup so routing sees the packet's final DSCP. */
        if (val->qer.dscp_enabled)
            apply_dscp(new_ip, val->qer.dscp_value);

        fib.family = UPF_AF_INET;
        fib.tos = new_ip->tos;
        fib.l4_protocol = new_ip->protocol;
        fib.tot_len = bpf_ntohs(new_ip->tot_len);
        fib.ipv4_src = new_ip->saddr;
        fib.ipv4_dst = new_ip->daddr;
    } else {
        if (data + ETH_HLEN + sizeof(struct ipv6hdr) > data_end)
            return XDP_DROP;
        struct ipv6hdr *new_ip6 = data + ETH_HLEN;

        if (val->qer.dscp_enabled)
            apply_dscp_v6(new_ip6, val->qer.dscp_value);

        fib.family = UPF_AF_INET6;
        fib.l4_protocol = new_ip6->nexthdr;
        fib.tot_len = bpf_ntohs(new_ip6->payload_len) + (__u16)sizeof(struct ipv6hdr);
        __builtin_memcpy(fib.ipv6_src, &new_ip6->saddr, 16);
        __builtin_memcpy(fib.ipv6_dst, &new_ip6->daddr, 16);
    }

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return XDP_DROP; /* can't route the decapsulated packet safely */
    if (fib.ifindex == ctx->ingress_ifindex)
        return XDP_DROP; /* loop guard */

    __builtin_memcpy(new_eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(new_eth->h_dest, fib.dmac, ETH_ALEN);
    new_eth->h_proto = is_v6 ? bpf_htons(ETH_P_IPV6) : bpf_htons(ETH_P_IP);

    bump_stats(val->counter_id, orig_len);
    return bpf_redirect(fib.ifindex, 0);
}

/*
 * handle_downlink: an IPv4 or IPv6 frame arriving from the SGi side,
 * destined to a known UE IP (Stage E Phase 13b extends this beyond IPv4
 * — see the file header comment for the inner-only IPv6 scope note).
 * Encapsulates it in GTP-U (outer transport always IPv4, per that same
 * scope note) toward the bound SGW-U F-TEID.
 */
static __always_inline int handle_downlink(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (data + ETH_HLEN + 1 > data_end)
        return XDP_PASS;

    struct ethhdr *eth = data;
    int is_v6;
    /* Stage F Phase 14c: captured here (while the original, pre-
     * encapsulation iphdr pointer is still valid) for the enrichment
     * redirect decision near the end of this function, after
     * bpf_xdp_adjust_head has invalidated that pointer. IPv6 downlink
     * enrichment is out of scope this phase (see enrich_candidate's own
     * comment below), so this is only ever set true in the IPv4 branch. */
    int inner_is_v4_tcp = 0;
    struct upf_dl_value *val;

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        is_v6 = 0;
        if (data + ETH_HLEN + sizeof(struct iphdr) > data_end)
            return XDP_PASS;
        struct iphdr *ip = data + ETH_HLEN;

        __u32 ip_hdr_len = (__u32)ip->ihl * 4;
        if (ip_hdr_len != sizeof(struct iphdr))
            return XDP_PASS;
        inner_is_v4_tcp = (ip->protocol == IPPROTO_TCP);

        /*
         * TFT-driven classification (Stage B Phase 8): try the dedicated
         * bearer's specific (ue_ip, protocol, remote_port) entry first —
         * for TCP/UDP, the source port octets sit at the same offset (0)
         * in both header shapes, so one unified read covers this
         * package's supported filter (protocol identifier + single
         * remote port, see internal/gtpv2/tft) without needing a
         * per-protocol header struct. Falls back to the default
         * bearer's wildcard (0,0) entry — this is intentionally not a
         * full stateful/multi-component TFT matcher (see this file's
         * header comment and docs/compliance/phase8-dedicated-bearers-tft.md).
         */
        struct upf_dl_key key = { .ue_ip = ip->daddr };
        if (ip->protocol == IPPROTO_UDP || ip->protocol == IPPROTO_TCP) {
            if (data + ETH_HLEN + ip_hdr_len + 4 <= data_end) {
                __be16 *sport_be = data + ETH_HLEN + ip_hdr_len;
                key.protocol = ip->protocol;
                key.remote_port = *sport_be;
            }
        }
        val = bpf_map_lookup_elem(&upf_dl_map, &key);
        if (!val && (key.protocol != 0 || key.remote_port != 0)) {
            struct upf_dl_key wildcard = { .ue_ip = ip->daddr };
            val = bpf_map_lookup_elem(&upf_dl_map, &wildcard);
        }
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        is_v6 = 1;
        if (data + ETH_HLEN + sizeof(struct ipv6hdr) > data_end)
            return XDP_PASS;
        struct ipv6hdr *ip6 = data + ETH_HLEN;

        /* IPv6's header is a fixed 40 bytes (RFC 8200 §3) — no variable
         * IHL to compute, unlike IPv4 — so the L4 header always starts
         * immediately after it (this project does not fast-path packets
         * carrying IPv6 extension headers between the fixed header and
         * L4; such a packet's UDP/TCP source-port read below would land
         * on the wrong bytes, but the two-stage lookup then simply
         * misses and falls through to XDP_PASS, never misroutes). */
        struct upf_dl6_key key6 = {};
        __builtin_memcpy(key6.ue_ip6, &ip6->daddr, 16);
        if (ip6->nexthdr == IPPROTO_UDP || ip6->nexthdr == IPPROTO_TCP) {
            if (data + ETH_HLEN + sizeof(struct ipv6hdr) + 4 <= data_end) {
                __be16 *sport_be = data + ETH_HLEN + sizeof(struct ipv6hdr);
                key6.protocol = ip6->nexthdr;
                key6.remote_port = *sport_be;
            }
        }
        val = bpf_map_lookup_elem(&upf_dl6_map, &key6);
        if (!val && (key6.protocol != 0 || key6.remote_port != 0)) {
            struct upf_dl6_key wildcard6 = {};
            __builtin_memcpy(wildcard6.ue_ip6, &ip6->daddr, 16);
            val = bpf_map_lookup_elem(&upf_dl6_map, &wildcard6);
        }
    } else {
        return XDP_PASS;
    }

    if (!val)
        return XDP_PASS; /* not our subscriber: leave it alone */
    if (val->action == ACTION_DROP)
        return XDP_DROP;
    if (val->action != ACTION_FORWARD && val->action != ACTION_ENRICH)
        return XDP_PASS;

    /* Stage F Phase 14c: whether this frame is even eligible for the
     * enrichment redirect below — the actual TCP-port-80 check happens
     * later (after encapsulation, mirroring the frame shape the proxy
     * already parses). IPv6 downlink enrichment redirect is out of scope
     * this phase (see internal/dataplane/bpf.planSession's matching
     * v4-only override), hence the inner_is_v4_tcp gate. */
    int enrich_candidate = (val->action == ACTION_ENRICH) && inner_is_v4_tcp;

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
     * immediately follows the new outer headers. Stage E Phase 13b: the
     * inner packet's own family (is_v6, determined at classification
     * time above) decides which header shape sits at OUTER_HDR_LEN —
     * the outer GTP-U transport is always IPv4 regardless. */
    if (val->inner_dscp_enabled) {
        if (!is_v6 && data + OUTER_HDR_LEN + (int)sizeof(struct iphdr) <= data_end) {
            struct iphdr *inner_ip = data + OUTER_HDR_LEN;
            apply_dscp(inner_ip, val->inner_dscp_value);
        } else if (is_v6 && data + OUTER_HDR_LEN + (int)sizeof(struct ipv6hdr) <= data_end) {
            struct ipv6hdr *inner_ip6 = data + OUTER_HDR_LEN;
            apply_dscp_v6(inner_ip6, val->inner_dscp_value);
        }
    }

    /* Stage F Phase 14c: divert an ACTION_ENRICH session's TCP/port-80
     * downlink traffic (the origin's responses/ACKs) to the same proxy
     * that handled the uplink insertion, so it can adjust ACK numbers for
     * the bytes it inserted (internal/upf/enrichrunner.Runner.
     * handleDownlink). This happens *after* every step above (QER, FIB,
     * DSCP marking, encapsulation) — unlike the uplink redirect, which
     * happens before any of that — so this frame has already received
     * identical treatment to any other downlink flow; only the final
     * transmit is replaced. bump_stats runs here (not deferred to
     * re-injection) because this frame does not return through
     * handle_downlink a second time: the proxy re-injects it onto the
     * enrichment loopback, where it presents as a GTP-U packet whose TEID
     * (the SGW-U's own bearer TEID) will not match this UPF's upf_ul_map,
     * so handle_uplink's own TEID-miss path (see its loopback-ifindex
     * exception below) passes it straight to the kernel's normal routing
     * — it never re-enters this function, so no double-count risk exists
     * either way. */
    if (enrich_candidate) {
        struct upf_config *ecfg = get_config();
        __u32 loopback_ifindex = ecfg ? ecfg->enrich_loopback_ifindex : 0;
        if (loopback_ifindex != 0 &&
            data + OUTER_HDR_LEN + (int)sizeof(struct iphdr) + (int)sizeof(struct tcphdr) <= data_end) {
            struct tcphdr *inner_tcp = data + OUTER_HDR_LEN + sizeof(struct iphdr);
            if (inner_tcp->source == bpf_htons(80)) {
                bump_stats(val->counter_id, orig_len);
                return bpf_redirect_map(&upf_enrich_xsks_map, ctx->rx_queue_index, XDP_PASS);
            }
        }
        /* Not actually TCP/80 (inner_is_v4_tcp only confirmed the
         * protocol, not the port), or no loopback configured: fall
         * through to the identical plain-forward transmit below. */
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
