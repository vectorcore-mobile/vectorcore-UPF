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
 *
 * Audit H-5: uplink G-PDUs with the S, PN or E flag set are decapsulated
 * too (the optional fields and any known extension headers are skipped —
 * see gtpu_hdr_len). Audit M-10: a FIB result of NO_NEIGH asks userspace
 * to resolve the next hop (request_neigh), since nothing else would. See
 * docs/compliance/h5-m10-gtpu-flags-neighbour-resolution.md.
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
/* ACTION_REDIRECT (audit C-4): the rule's FAR is a quota-action FAR with
 * Redirect Information (TS 29.244 §5.4.7, §5.2.2.2.1). The uplink TCP
 * dest-port-80 traffic it matches is handed, still encapsulated, to
 * upf_redirect_rb, where internal/upf/redirect answers it with an HTTP
 * redirect; everything else on the rule is dropped. Never set on a
 * downlink rule (internal/dataplane/bpf.planSession). */
#define ACTION_REDIRECT 4

/* UPF_MAX_FILTERS (audit C-4) bounds a rule's allow-list: the SDF-filtered
 * PDRs that take precedence over it (struct upf_filter). An engineering
 * limit matching internal/dataplane/bpf.MaxFilters, not a 3GPP value. */
#define UPF_MAX_FILTERS 32

/* ENRICH_REINJECT_SENTINEL: internal/upf/enrichrunner marks a frame it is
 * handing back to the kernel via BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES)
 * (the "back into XDP" leg of the round trip through the userspace
 * enrichment proxy) by setting ctx->rx_queue_index to this reserved value
 * in the syscall's ctx_in (see xdp_md's rx_queue_index field) — a real
 * NIC never produces this value (driver-assigned queue indices are always
 * small, dense integers). This is ACTION_ENRICH's only signal that a
 * frame already went through the proxy and must not be diverted a second
 * time (it falls through to identical ACTION_FORWARD handling instead) —
 * see the ACTION_ENRICH site in handle_uplink below. ctx->ingress_ifindex
 * for that same re-injected frame is set to this UPF's real S5/S8-U
 * ifindex (not a synthetic value), because it still feeds a real
 * bpf_fib_lookup call for that frame — see internal/upf/enrichrunner's
 * re-injection doc comment for the full reasoning. */
#define ENRICH_REINJECT_SENTINEL 0xFFFFFFFFu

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

#define GTP_HDR_LEN     8u   /* mandatory part of the GTP-U header; the only form this UPF sends */
#define OUTER_HDR_LEN   (ETH_HLEN + (int)sizeof(struct iphdr) + (int)sizeof(struct udphdr) + (int)GTP_HDR_LEN)

struct upf_ul_key {
    __u32 teid;
};

/*
 * QER-derived fields (Stage B Phase 7), same shape reused on upf_ul_value,
 * upf_dl_value and upf_filter: gate_open governs the Gate Status of every
 * QER associated with the rule's PDR (TS 29.244 §8.2.7 — closed if any of
 * them is closed for this direction); dscp_enabled/dscp_value is per-rule
 * Transport Level Marking / QCI-driven marking (§8.2.12, and UPF-local
 * inner marking with no wire IE — see the file header comment).
 *
 * Audit M-3/M-15: the MBR policer is no longer stored here. TS 29.244
 * §5.4.4 associates one QER "to all the PDRs" it applies to (the APN-AMBR
 * QER to every non-GBR PDR of the PDN connection, a bearer QER to every
 * PDR of the bearer), so its token bucket must be shared by every map
 * entry compiled from those PDRs — an IPv4v6 session's two downlink
 * entries, a bearer's several SDF-filter entries. qer_slot[] names the
 * shared buckets in upf_qer_map (0 = none); a PDR may reference up to
 * UPF_MAX_QERS QERs with an MBR (Table 7.5.2.2-1: "Several IEs within the
 * same IE type may be present to represent a list of QERs").
 */
#define UPF_MAX_QERS 2

struct upf_qer_state {
    __u8   gate_open;
    __u8   dscp_enabled;
    __u8   dscp_value;   /* 0-63 */
    __u8   _pad;
    __u32  qer_slot[UPF_MAX_QERS];
};

/*
 * upf_qer_bucket is one QER's MBR (§8.2.8, kbps; 0 = unlimited) for one
 * direction and its token-bucket policer state, refilled and drained by
 * qer_take (the tb_* fields are not part of the PFCP-signaled QER value).
 */
struct upf_qer_bucket {
    __u32  mbr_kbps;
    __u32  _pad;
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
    __u32 filter_set;     /* audit C-4: upf_filter_map set checked before action */
    __u32 n_filters;      /* 0 = no allow-list */
};

/*
 * Stage B Phase 8 (dedicated bearers + TFT/SDF classification):
 * upf_dl_key gained remote_port/protocol so more than one downlink rule
 * can exist for the same UE IP — one per bearer. remote_port/protocol=0
 * is the default bearer's catch-all entry (no TFT — matches TS 24.008's
 * "create new TFT" not being present on the default bearer at all); a
 * dedicated bearer's downlink packet filter whose SDF Filter is exactly a
 * protocol and one remote port gets its own entry keyed on them; any other
 * filter (addresses, port ranges, local ports — audit M-15's general TFT
 * filters) is an allow-list entry (upf_filter_map) of the rules it
 * out-ranks (internal/dataplane/bpf.planSession). handle_downlink below does a specific-then-wildcard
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
    __u32  filter_set;             /* audit C-4: see upf_ul_value */
    __u32  n_filters;
};

/*
 * Audit C-4: allow-list filters. A rule (upf_ul_value/upf_dl_value) with
 * n_filters > 0 first checks the packet against entries 0..n_filters-1 of
 * its filter set, in order; the first match decides (RFC 6733 §4.3:
 * "Rules for the appropriate direction are evaluated in order, with the
 * first matched rule terminating the evaluation"). A match with
 * ACTION_FORWARD forwards the packet under the filter's own counter (and,
 * downlink, toward the filter's own GTP-U peer); ACTION_DROP drops it.
 * No match falls through to the rule's own action. Each entry is the BPF
 * projection of one PFCP PDR whose PDI carries an SDF Filter and whose
 * precedence beats the rule's PDR (internal/dataplane/bpf.planSession) —
 * PFCP stays authoritative (rule C21).
 *
 * The match fields are in remote/local terms (TS 29.212 §5.4.2: the Flow
 * Description's "source" is the remote end, "destination" the UE), so
 * the same entry shape serves both directions: uplink remote = inner
 * destination, downlink remote = inner source.
 */
struct upf_filter_key {
    __u32 set_id;
    __u32 idx;
};

struct upf_filter {
    __u8   family;        /* 0 = any address; UPF_AF_INET or UPF_AF_INET6 */
    __u8   prefix_len;
    __u8   proto;         /* 0 = any ("ip") */
    __u8   action;        /* ACTION_FORWARD or ACTION_DROP */
    __u16  rport_lo;      /* host byte order; 0-65535 = any */
    __u16  rport_hi;
    __u16  lport_lo;
    __u16  lport_hi;
    __u8   raddr[16];     /* network byte order; IPv4 in raddr[0..3] */
    __u32  counter_id;
    __be32 teid_be;       /* downlink: GTP-U TEID toward the access peer */
    __be32 peer_ip;       /* downlink: access peer address (outer dst) */
    /* audit M-15: the filter PDR's own QERs and marking (a dedicated
     * bearer's SDF filter is policed by its bearer's QER, not by the rule
     * it is listed on); also its inner DSCP on downlink. */
    struct upf_qer_state qer;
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
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct upf_filter_key);
    __type(value, struct upf_filter);
    __uint(max_entries, 65536);
} upf_filter_map SEC(".maps");

/* Audit M-3/M-15: shared QER buckets, keyed by the slot the compiler
 * allocates per (PFCP session, QER, direction). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct upf_qer_bucket);
    __uint(max_entries, 65536);
} upf_qer_map SEC(".maps");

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

/* upf_enrich_ul_rb / upf_enrich_dl_rb (header-enrichment transport
 * redesign, superseding Stage F Phase 14b/14c's AF_XDP+veth mechanism —
 * see docs/compliance/header-enrichment-ringbuf-live-frames.md): ring
 * buffers, not sockets bound to any interface. handle_uplink hands a
 * still-GTP-U-encapsulated ACTION_ENRICH frame to upf_enrich_ul_rb
 * *before* decapsulation (same point Phase 14 always redirected at);
 * handle_downlink hands a fully-encapsulated, already FIB/DSCP/counter-
 * processed frame to upf_enrich_dl_rb at the very end (same point Phase
 * 14c always redirected at). internal/upf/enrichrunner reads both via
 * cilium/ebpf's ringbuf.Reader, edits the frame, and hands the result
 * back to the kernel via BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES) rather
 * than writing it to any device — see that package's doc comment. Sized
 * 256KiB: this path only ever carries the low-volume TCP/port-80 subset
 * of an enrichment-enabled APN's traffic (see ACTION_ENRICH's own doc
 * comment), not the bulk GTP-U dataplane.
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 262144);
} upf_enrich_ul_rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 262144);
} upf_enrich_dl_rb SEC(".maps");

/* ENRICH_MAX_FRAME_LEN / struct enrich_frame: the verifier rejects
 * bpf_ringbuf_output(map, data, len, 0) when data is a raw XDP packet
 * pointer ("helper access to the packet is not allowed" — PTR_TO_PACKET
 * is not accepted as a generic ARG_PTR_TO_MEM helper argument). The
 * kernel-sanctioned way to move packet bytes into a ring buffer record
 * is bpf_ringbuf_reserve() a normal (non-packet) buffer of a fixed,
 * compile-time-known size, then bpf_xdp_load_bytes() (added in the same
 * 5.18 kernel series as BPF_F_TEST_XDP_LIVE_FRAMES, so no new kernel
 * version floor) to copy from the packet into it, then submit. 2048
 * covers a GTP-U-encapsulated 1500-byte-MTU frame with headroom; the
 * ring buffer's real length field (not the fixed record size) tells
 * internal/upf/enrichrunner how many of those bytes are the real frame.
 */
#define ENRICH_MAX_FRAME_LEN 2048

struct enrich_frame {
    __u32 len;
    __u8 data[ENRICH_MAX_FRAME_LEN];
};

/* upf_redirect_rb (audit C-4): uplink ACTION_REDIRECT TCP/80 frames, still
 * GTP-U encapsulated, for internal/upf/redirect. Same record layout as
 * the enrichment ring buffers (struct enrich_frame). Only HTTP requests
 * of subscribers whose final units are used up land here. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 262144);
} upf_redirect_rb SEC(".maps");

/* Audit M-10: next-hop neighbour resolution requests. bpf_fib_lookup only
 * reads the kernel's neighbour table; it never starts ARP/ND itself. When
 * a next hop has no valid entry (BPF_FIB_LKUP_RET_NO_NEIGH) the packet is
 * dropped and the next hop is reported here; internal/upf/neigh asks the
 * kernel to resolve it (RTM_NEWNEIGH with NTF_USE), and later packets
 * take the fast path again. upf_neigh_last rate-limits the reports to one
 * per next hop per NEIGH_REQ_INTERVAL_NS, so a flood of packets toward an
 * unresolved next hop produces a handful of ring buffer records, not one
 * per packet. struct upf_neigh_req is the record layout
 * internal/upf/neigh decodes (24 bytes, host byte order ifindex). */
struct upf_neigh_req {
    __u32 ifindex;   /* egress device from the FIB lookup */
    __u8  family;    /* UPF_AF_INET or UPF_AF_INET6 */
    __u8  _pad[3];
    __u8  addr[16];  /* next hop, network byte order; IPv4 in addr[0..3] */
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024); /* a multiple of the page size on 4K and 64K page kernels */
} upf_neigh_rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct upf_neigh_req);
    __type(value, __u64); /* bpf_ktime_get_ns() of the last report */
    __uint(max_entries, 1024);
} upf_neigh_last SEC(".maps");

/* NEIGH_REQ_INTERVAL_NS is this project's own rate-limit choice, not a
 * 3GPP value (rule C16 does not apply). */
#define NEIGH_REQ_INTERVAL_NS 1000000000ULL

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
 * qer_take: MBR token-bucket check for one shared QER bucket. Mutates q
 * in place (the bucket lives in upf_qer_map). Concurrent packets on
 * different CPUs can race on this update (lost token accounting), which
 * makes the bucket an approximation under concurrent load, not an exact
 * rate limiter — an accepted engineering tradeoff, not a correctness bug
 * in the PFCP/QER model itself (the QER's MBR value is still applied;
 * only the fairness of concurrent enforcement is approximate).
 */
static __always_inline int qer_take(struct upf_qer_bucket *q, __u64 pkt_len)
{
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

/*
 * qer_allow: Gate Status, then every associated QER's MBR (audit
 * M-3/M-15). A packet a later bucket refuses has already been taken from
 * an earlier one — the same per-packet approximation as qer_take's.
 */
static __always_inline int qer_allow(const struct upf_qer_state *q, __u64 pkt_len)
{
    if (!q->gate_open)
        return 0;
#pragma unroll
    for (int i = 0; i < UPF_MAX_QERS; i++) {
        __u32 slot = q->qer_slot[i];
        if (!slot)
            continue;
        struct upf_qer_bucket *b = bpf_map_lookup_elem(&upf_qer_map, &slot);
        if (b && !qer_take(b, pkt_len))
            return 0;
    }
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
 * request_neigh (audit M-10): report fib's next hop after a
 * BPF_FIB_LKUP_RET_NO_NEIGH result. On that result the kernel has already
 * written the egress device to fib->ifindex and, for a gateway route, the
 * gateway to fib->ipv4_dst/ipv6_dst (both are set before the neighbour
 * lookup; the ifindex output on NO_NEIGH has been guaranteed since Linux
 * 5.10, below this program's 5.18 floor). For a directly connected
 * destination ipv4_dst/ipv6_dst is unchanged, which is then the next hop.
 */
static __always_inline void request_neigh(const struct bpf_fib_lookup *fib)
{
    struct upf_neigh_req req = {};
    req.ifindex = fib->ifindex;
    req.family = fib->family;
    if (fib->family == UPF_AF_INET6)
        __builtin_memcpy(req.addr, fib->ipv6_dst, 16);
    else
        __builtin_memcpy(req.addr, &fib->ipv4_dst, 4);

    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&upf_neigh_last, &req);
    if (last && now - *last < NEIGH_REQ_INTERVAL_NS)
        return;
    bpf_map_update_elem(&upf_neigh_last, &req, &now, BPF_ANY);
    bpf_ringbuf_output(&upf_neigh_rb, &req, sizeof(req), 0);
}

/*
 * Audit C-5 (Error Indication, TS 29.281 §7.3.1): with
 * unknown_teid_drop set, an uplink G-PDU whose TEID has no installed rule
 * is dropped here and never reaches internal/upf/gtpu's socket, which
 * would otherwise answer it. So it is reported on upf_teid_rb instead,
 * and userspace — after checking PFCP state, which is authoritative
 * (rule C21) — returns the Error Indication. With unknown_teid_drop clear
 * the G-PDU is passed to the stack and reaches the socket directly. A
 * full ring buffer drops the report (load shedding under a flood).
 */
struct upf_teid_report {
    __u32 teid;  /* host byte order, as upf_ul_key.teid */
    __u32 saddr; /* outer IPv4 source, network byte order */
    __u32 daddr; /* outer IPv4 destination, network byte order */
};
/* internal/upf/gtpu.ParseUnknownTEIDReport decodes exactly this layout. */
_Static_assert(sizeof(struct upf_teid_report) == 12, "upf_teid_report layout");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024); /* page multiple, incl. 64 KiB pages */
} upf_teid_rb SEC(".maps");

/* gtpu_hdr_len results. */
#define GTPU_HDR_OK    0  /* *hdr_len is the full header length */
#define GTPU_HDR_PUNT  1  /* well formed, but needs the userspace slow path */
#define GTPU_HDR_BAD   2  /* malformed: discard */

/* GTP_EXT_WALK_MAX bounds the bpf_loop walk of the extension header chain.
 * Every extension header is at least GTP_EXT_UNIT octets and the whole
 * chain lies inside the 16-bit GTP-U Length field (§5.1), so no chain can
 * have more than 0xFFFF / 4 < 16384 headers: the walk never stops early on
 * a well-formed G-PDU. An engineering bound derived from the spec's field
 * sizes, not a 3GPP value (rule C16 does not apply). bpf_loop (kernel
 * 5.17) verifies the callback once, whatever the count. */
#define GTP_EXT_WALK_MAX 16384
/* GTP_INNER_OFF_MAX bounds the inner packet's offset so the verifier
 * accepts data + inner_off plus the fixed header offsets read after it (it
 * requires umax + offset <= MAX_PACKET_OFF, 0xFFFF). It never rejects a
 * receivable frame: an XDP buffer without frags is at most one page minus
 * headroom and skb_shared_info, below 0xFF00 even with 64 KiB pages. */
#define GTP_INNER_OFF_MAX 0xFF00u

/* gtp_ext_known: a type with bit 8 set that this receiver knows (see
 * headers/gtpu.h). */
static __always_inline int gtp_ext_known(__u8 t)
{
    return t == GTP_EXT_RAN_CONTAINER || t == GTP_EXT_LONG_PDCP_PDU_OLD ||
           t == GTP_EXT_XW_RAN_CONTAINER || t == GTP_EXT_NR_RAN_CONTAINER ||
           t == GTP_EXT_PDU_SESSION_CONT || t == GTP_EXT_PDCP_PDU_NUMBER;
}

/* gtp_ext_walk is the bpf_loop state for gtpu_hdr_len's chain walk. */
struct gtp_ext_walk {
    struct xdp_md *ctx;
    __u32 off;    /* offset of the current extension header's length octet */
    __u32 end;    /* gtp_off + GTP_HDR_LEN + Length: the header must end by here */
    __u8 next;    /* type of the extension header at off */
    __u8 result;  /* GTPU_HDR_* once the walk stops */
};

/* gtp_ext_step: one extension header per call (§5.2.1, Figure 5.2.1-1).
 * Returns 1 to stop the walk with w->result set, 0 to continue. Bytes are
 * read with bpf_xdp_load_bytes, which fails past the end of the frame, so
 * the callback needs no packet pointers. */
static long gtp_ext_step(__u64 index, void *arg)
{
    struct gtp_ext_walk *w = arg;
    __u8 b;

    if (w->next == GTP_EXT_NONE) {
        w->result = GTPU_HDR_OK;
        return 1;
    }
    if ((w->next & GTP_EXT_COMPREHENSION_REQ) && !gtp_ext_known(w->next)) {
        w->result = GTPU_HDR_PUNT;
        return 1;
    }
    w->result = GTPU_HDR_BAD; /* until this header is fully read */
    if (w->off >= w->end || bpf_xdp_load_bytes(w->ctx, w->off, &b, 1))
        return 1;
    if (b == 0)
        return 1; /* "n is a positive integer" */
    __u32 n = (__u32)b * GTP_EXT_UNIT;
    if (n > w->end - w->off)
        return 1; /* runs past the Length field */
    w->off += n;
    if (bpf_xdp_load_bytes(w->ctx, w->off - 1, &b, 1))
        return 1;
    w->next = b; /* its Next Extension Header Type */
    return 0;
}

/*
 * gtpu_hdr_len (audit H-5): the full length of the GTP-U header at
 * gtp_off, including the optional fields and any extension headers, per
 * TS 29.281 §5.1/§5.2.1 (constants and quoted extracts in headers/gtpu.h).
 * The caller has bounds-checked the 8-byte mandatory part.
 *   - S, PN, E all clear: 8 bytes.
 *   - any set: octets 9-12 are present (NOTE 4). The Sequence Number and
 *     N-PDU Number are not used by this UPF. The Next Extension Header
 *     Type is read only when E is set (NOTE 3).
 *   - each extension header is skipped by its length, however many there
 *     are, unless its type is unknown and marked comprehension-required
 *     (bit 8). §5.2.1 then requires the receiver to "send a Supported
 *     Extension Headers Notification to the originator of the GTP-PDU,
 *     discard the message and log an error"; that needs userspace
 *     (internal/upf/gtpu), so the frame is punted.
 *   - malformed (truncated, an extension length of 0, or a header longer
 *     than the GTP-U Length field, which per §5.1 counts the optional
 *     fields and extension headers): GTPU_HDR_BAD.
 * Packet pointers derived before a call to this function must be
 * re-derived after it (it calls bpf_loop).
 */
static __always_inline int gtpu_hdr_len(struct xdp_md *ctx, void *data, void *data_end, __u32 gtp_off, __u32 *hdr_len)
{
    struct gtpuhdr *gtp = data + gtp_off;
    __u8 flags = gtp->flags;
    __u32 msg_len = bpf_ntohs(gtp->message_length);

    if (!(flags & (GTP_E_FLAG | GTP_S_FLAG | GTP_PN_FLAG))) {
        *hdr_len = GTP_HDR_LEN;
        return GTPU_HDR_OK;
    }
    if (msg_len < GTP_OPT_LEN)
        return GTPU_HDR_BAD;

    __u8 *p = data + gtp_off + GTP_NEXT_EXT_TYPE_OFF;
    if ((void *)(p + 1) > data_end)
        return GTPU_HDR_BAD;
    if (!(flags & GTP_E_FLAG)) {
        *hdr_len = GTP_HDR_LEN + GTP_OPT_LEN;
        return GTPU_HDR_OK;
    }

    struct gtp_ext_walk w = {
        .ctx = ctx,
        .off = gtp_off + GTP_HDR_LEN + GTP_OPT_LEN,
        .end = gtp_off + GTP_HDR_LEN + msg_len,
        .next = *p,
        .result = GTPU_HDR_BAD, /* if the walk never runs */
    };
    bpf_loop(GTP_EXT_WALK_MAX, gtp_ext_step, &w, 0);
    if (w.result != GTPU_HDR_OK)
        return w.result;
    *hdr_len = w.off - gtp_off;
    return GTPU_HDR_OK;
}

/* pkt_meta (audit C-4): the fields an allow-list filter matches, in
 * remote/local terms (see struct upf_filter). */
struct pkt_meta {
    __u8  family;
    __u8  proto;
    __u8  has_ports;   /* TCP/UDP/SCTP with the port octets present */
    __u8  _pad;
    __u16 rport;       /* host byte order */
    __u16 lport;
    __u8  raddr[16];
};

/* l4_has_ports: RFC 6733 §4.3 ports apply "With the TCP, UDP, and SCTP
 * protocols" (IANA protocol numbers 6, 17, 132). */
static __always_inline int l4_has_ports(__u8 proto)
{
    return proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == 132;
}

/* filter_walk is the bpf_loop state for match_filters. The packet's
 * fields are copied in (not pointed to), so the callback reads only its
 * own argument. */
struct filter_walk {
    struct pkt_meta m;
    __u32 set_id;
    __u32 n;
    __s32 hit;
};

static __always_inline int prefix_match(const __u8 *a, const __u8 *b, __u8 bits)
{
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (bits >= 8) {
            if (a[i] != b[i])
                return 0;
            bits -= 8;
        } else if (bits > 0) {
            __u8 mask = (__u8)(0xFF << (8 - bits));
            if ((a[i] & mask) != (b[i] & mask))
                return 0;
            bits = 0;
        }
    }
    return 1;
}

static long filter_step(__u64 index, void *arg)
{
    struct filter_walk *w = arg;
    if (index >= w->n)
        return 1;
    struct upf_filter_key k = { .set_id = w->set_id, .idx = (__u32)index };
    struct upf_filter *f = bpf_map_lookup_elem(&upf_filter_map, &k);
    if (!f)
        return 0;
    struct pkt_meta *m = &w->m;
    if (f->proto && f->proto != m->proto)
        return 0;
    if (f->rport_lo != 0 || f->rport_hi != 0xFFFF) {
        if (!m->has_ports || m->rport < f->rport_lo || m->rport > f->rport_hi)
            return 0;
    }
    if (f->lport_lo != 0 || f->lport_hi != 0xFFFF) {
        if (!m->has_ports || m->lport < f->lport_lo || m->lport > f->lport_hi)
            return 0;
    }
    if (f->family) {
        if (f->family != m->family)
            return 0;
        if (!prefix_match(f->raddr, m->raddr, f->prefix_len))
            return 0;
    }
    w->hit = (__s32)index;
    return 1;
}

/* match_filters returns the first matching filter of set_id, or NULL.
 * Packet pointers must be re-derived after it (it calls bpf_loop). */
static __always_inline struct upf_filter *match_filters(__u32 set_id, __u32 n, struct pkt_meta *m)
{
    if (n == 0)
        return NULL;
    if (n > UPF_MAX_FILTERS)
        n = UPF_MAX_FILTERS;
    struct filter_walk w = { .m = *m, .set_id = set_id, .n = n, .hit = -1 };
    bpf_loop(UPF_MAX_FILTERS, filter_step, &w, 0);
    if (w.hit < 0)
        return NULL;
    struct upf_filter_key k = { .set_id = set_id, .idx = (__u32)w.hit };
    return bpf_map_lookup_elem(&upf_filter_map, &k);
}

/* frame_to_ringbuf copies the whole frame (up to ENRICH_MAX_FRAME_LEN)
 * into rb. Returns 1 if submitted. See the uplink ACTION_ENRICH site for
 * why barrier_var() is needed before bpf_xdp_load_bytes. */
static __always_inline int frame_to_ringbuf(struct xdp_md *ctx, void *rb)
{
    __u64 len = (__u64)ctx->data_end - (__u64)ctx->data;
    __u32 copy_len = len > ENRICH_MAX_FRAME_LEN ? ENRICH_MAX_FRAME_LEN : (__u32)len;
    barrier_var(copy_len);
    if (copy_len < 1)
        copy_len = 1;
    if (copy_len > ENRICH_MAX_FRAME_LEN)
        copy_len = ENRICH_MAX_FRAME_LEN;
    struct enrich_frame *rec = bpf_ringbuf_reserve(rb, sizeof(*rec), 0);
    if (!rec)
        return 0;
    if (bpf_xdp_load_bytes(ctx, 0, rec->data, copy_len) != 0) {
        bpf_ringbuf_discard(rec, 0);
        return 0;
    }
    rec->len = copy_len;
    bpf_ringbuf_submit(rec, 0);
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

    /* A G-PDU: every return from here on is final. */
    *handled = 1;

    /* Audit H-5: the header may carry the optional fields and extension
     * headers (S/PN/E). gtpu_hdr_len returns its full length. */
    __u32 gtp_off = ETH_HLEN + ip_hdr_len + sizeof(struct udphdr);
    __u32 gtp_hdr_len = GTP_HDR_LEN;
    int hr = gtpu_hdr_len(ctx, data, data_end, gtp_off, &gtp_hdr_len);
    if (hr == GTPU_HDR_PUNT)
        return XDP_PASS; /* to internal/upf/gtpu's slow path */
    if (hr != GTPU_HDR_OK)
        return XDP_DROP;

    /* gtpu_hdr_len may have called bpf_loop: re-derive packet pointers. */
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (data + gtp_off + GTP_HDR_LEN > data_end)
        return XDP_DROP;
    gtp = data + gtp_off;

    __u32 inner_off = gtp_off + gtp_hdr_len;
    if (inner_off > GTP_INNER_OFF_MAX)
        return XDP_DROP; /* unreachable for a receivable frame, see GTP_INNER_OFF_MAX */
    /* Minimal bound to safely peek the inner packet's IP version nibble
     * (Stage E Phase 13b — the T-PDU per TS 29.281 §7.2.1 can be IPv4 or
     * IPv6; version lives in the top nibble of the very first inner
     * byte in both). Family-specific full-header bounds are re-checked
     * below once the version is known. */
    __u8 *inner = data + inner_off;
    if ((void *)(inner + 1) > data_end)
        return XDP_PASS; /* truncated inner packet: safe fallback */

    __u8 inner_ver = *inner >> 4;

    struct upf_ul_key key = { .teid = bpf_ntohl(gtp->teid) };
    struct upf_ul_value *val = bpf_map_lookup_elem(&upf_ul_map, &key);
    if (!val) {
        /* header-enrichment transport redesign: a downlink-enrichment
         * re-injected frame no longer reaches this function at all — it
         * is re-injected via the dedicated xdp_reinject_tx program
         * instead of xdp_upf_gtpu_func (see that program's doc comment
         * and docs/compliance/header-enrichment-ringbuf-live-frames.md),
         * so an unknown TEID here is always a genuine unknown-TEID case,
         * governed by unknown_teid_drop alone. */
        struct upf_config *cfg = get_config();
        if (cfg && cfg->unknown_teid_drop) {
            /* §7.3.1: "If the TEID of the incoming G-PDU is different
             * from the value 'all zeros' the GTP-U node shall also return
             * a GTP error indication" — userspace sends it. */
            if (key.teid != 0) {
                struct iphdr *oip = data + ETH_HLEN; /* in range: checked above */
                struct upf_teid_report rep = {
                    .teid = key.teid, .saddr = oip->saddr, .daddr = oip->daddr,
                };
                bpf_ringbuf_output(&upf_teid_rb, &rep, sizeof(rep), 0);
            }
            return XDP_DROP;
        }
        return XDP_PASS;
    }
    /* Audit C-4: a DROP or REDIRECT rule may still forward the traffic its
     * allow-list matches, so only a rule without filters drops here. */
    if (val->action == ACTION_DROP && val->n_filters == 0)
        return XDP_DROP;
    if (val->action != ACTION_FORWARD && val->action != ACTION_ENRICH &&
        val->action != ACTION_DROP && val->action != ACTION_REDIRECT)
        return XDP_PASS;

    struct pkt_meta meta = {};
    int is_v6;
    if (inner_ver == 4) {
        is_v6 = 0;
        struct iphdr *inner_ip = (void *)inner;
        if ((void *)(inner_ip + 1) > data_end)
            return XDP_PASS; /* truncated inner packet: safe fallback */
        /* Anti-spoofing: the decapsulated packet's source IP must match
         * the UE IPv4 bound to this uplink TEID — and this bearer must
         * actually have an IPv4 address bound at all (a pure-IPv6
         * session's TEID must never accept IPv4 inner traffic). */
        if (!val->has_ip4 || inner_ip->saddr != val->ue_ip)
            return XDP_DROP;

        meta.family = UPF_AF_INET;
        meta.proto = inner_ip->protocol;
        __builtin_memcpy(meta.raddr, &inner_ip->daddr, 4);
        /* Ports are read only from the first fragment (RFC 6733 §4.3:
         * "Fragmented packets that have a non-zero offset ... will never
         * match a rule that has one or more port specifications"). */
        __u32 inner_ip_hdr_len = (__u32)inner_ip->ihl * 4;
        if (l4_has_ports(meta.proto) && !(inner_ip->frag_off & bpf_htons(0x1FFF)) &&
            inner_ip_hdr_len >= sizeof(struct iphdr) && inner_ip_hdr_len <= 60) {
            __be16 *ports = (void *)inner_ip + inner_ip_hdr_len;
            if ((void *)(ports + 2) <= data_end) {
                meta.has_ports = 1;
                meta.lport = bpf_ntohs(ports[0]);
                meta.rport = bpf_ntohs(ports[1]);
            }
        }
    } else if (inner_ver == 6) {
        is_v6 = 1;
        struct ipv6hdr *inner_ip6 = (void *)inner;
        if ((void *)(inner_ip6 + 1) > data_end)
            return XDP_PASS; /* truncated inner packet: safe fallback */
        if (!val->has_ip6 || !ip6_addr_eq((__u8 *)&inner_ip6->saddr, val->ue_ip6))
            return XDP_DROP;
        meta.family = UPF_AF_INET6;
        meta.proto = inner_ip6->nexthdr;
        __builtin_memcpy(meta.raddr, &inner_ip6->daddr, 16);
        if (l4_has_ports(meta.proto)) {
            __be16 *ports = (void *)(inner_ip6 + 1);
            if ((void *)(ports + 2) <= data_end) {
                meta.has_ports = 1;
                meta.lport = bpf_ntohs(ports[0]);
                meta.rport = bpf_ntohs(ports[1]);
            }
        }
    } else {
        /* Neither IPv4 nor IPv6 after a decapsulated G-PDU: not a shape
         * this fast path understands — fail safe, do not forward
         * unchecked (TS 29.281 §7.2.1's T-PDU is "the original packet",
         * always IP for the PDN types this project supports). */
        return XDP_DROP;
    }

    /* Audit C-4: the allow-list first, then the rule's own action. A
     * matching filter brings its own PDR's QoS (audit M-15). */
    __u8 action = val->action;
    __u32 counter_id = val->counter_id;
    struct upf_qer_state qos = val->qer;
    if (val->n_filters) {
        struct upf_filter *f = match_filters(val->filter_set, val->n_filters, &meta);
        if (f) {
            if (f->action != ACTION_FORWARD)
                return XDP_DROP;
            action = ACTION_FORWARD;
            counter_id = f->counter_id;
            qos = f->qer;
        }
    }
    if (action == ACTION_DROP)
        return XDP_DROP;
    if (action == ACTION_REDIRECT) {
        /* TS 29.244 §5.4.7: "For HTTP traffic redirection ... (to forward
         * the HTTP response message with a status code indicating
         * redirect)". Only cleartext HTTP (TCP/80) can be answered; the
         * rest of the rule's traffic is dropped. */
        if (meta.proto == IPPROTO_TCP && meta.has_ports && meta.rport == 80)
            frame_to_ringbuf(ctx, &upf_redirect_rb);
        return XDP_DROP;
    }

    /* Stage F Phase 14: ACTION_ENRICH only diverts TCP dest-port-80
     * (cleartext HTTP) traffic to the enrichment proxy — everything else
     * on the same rule (other ports, other protocols, IPv6 inner traffic
     * entirely, per this phase's stated IPv4/HTTP-only scope) falls
     * through to identical ACTION_FORWARD behavior below. The redirect
     * happens on the still-encapsulated frame (before the GTP-U/IP/UDP
     * headers are stripped) so the userspace proxy receives the same raw
     * frame this fast path would otherwise decapsulate, and
     * re-encapsulates it itself after inserting the configured header.
     * internal/upf/enrichrunner parses only the 8-byte GTP-U header form,
     * so a G-PDU with optional fields is forwarded unenriched, the same
     * fail-open as a full ring buffer. A frame the proxy already
     * processed and is handing back via BPF_PROG_RUN live-frame
     * re-injection (ENRICH_REINJECT_SENTINEL) is never re-diverted. Ring
     * buffer full or the copy failing: fail open, forward unenriched. */
    if (action == ACTION_ENRICH && !is_v6 && gtp_hdr_len == GTP_HDR_LEN &&
        ctx->rx_queue_index != ENRICH_REINJECT_SENTINEL &&
        meta.proto == IPPROTO_TCP && meta.has_ports && meta.rport == 80) {
        if (frame_to_ringbuf(ctx, &upf_enrich_ul_rb))
            return XDP_DROP;
    }

    /* match_filters / frame_to_ringbuf may have called helpers that
     * invalidate packet pointers: re-derive them. */
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (data + inner_off > data_end)
        return XDP_DROP;

    /* Audit H-6: usage counting and MBR policing are on the T-PDU (the
     * subscriber's own IP packet, TS 29.281 §7.2.1 "the original packet")
     * — the same quantity on uplink and downlink. Not the received frame:
     * that would add this direction's Ethernet + outer IP/UDP/GTP-U
     * overhead (inner_off bytes) to every URR Volume Measurement. The
     * inner IP header bound check above guarantees inner_off < length. */
    __u64 tpdu_len = (__u64)(data_end - data) - inner_off;

    /* QER: Gate Status + MBR policing (Stage B Phase 7) — family-agnostic. */
    if (!qer_allow(&qos, tpdu_len))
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
        if (qos.dscp_enabled)
            apply_dscp(new_ip, qos.dscp_value);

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

        if (qos.dscp_enabled)
            apply_dscp_v6(new_ip6, qos.dscp_value);

        fib.family = UPF_AF_INET6;
        fib.l4_protocol = new_ip6->nexthdr;
        fib.tot_len = bpf_ntohs(new_ip6->payload_len) + (__u16)sizeof(struct ipv6hdr);
        __builtin_memcpy(fib.ipv6_src, &new_ip6->saddr, 16);
        __builtin_memcpy(fib.ipv6_dst, &new_ip6->daddr, 16);
    }

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
        request_neigh(&fib); /* audit M-10 */
        return XDP_DROP;
    }
    if (rc != BPF_FIB_LKUP_RET_SUCCESS)
        return XDP_DROP; /* can't route the decapsulated packet safely */
    if (fib.ifindex == ctx->ingress_ifindex)
        return XDP_DROP; /* loop guard */

    __builtin_memcpy(new_eth->h_source, fib.smac, ETH_ALEN);
    __builtin_memcpy(new_eth->h_dest, fib.dmac, ETH_ALEN);
    new_eth->h_proto = is_v6 ? bpf_htons(ETH_P_IPV6) : bpf_htons(ETH_P_IP);

    bump_stats(counter_id, tpdu_len);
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
    struct pkt_meta meta = {};

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        is_v6 = 0;
        if (data + ETH_HLEN + sizeof(struct iphdr) > data_end)
            return XDP_PASS;
        struct iphdr *ip = data + ETH_HLEN;

        __u32 ip_hdr_len = (__u32)ip->ihl * 4;
        if (ip_hdr_len != sizeof(struct iphdr))
            return XDP_PASS;
        inner_is_v4_tcp = (ip->protocol == IPPROTO_TCP);

        /* Audit C-4 allow-list match fields: remote = source. */
        meta.family = UPF_AF_INET;
        meta.proto = ip->protocol;
        __builtin_memcpy(meta.raddr, &ip->saddr, 4);
        if (l4_has_ports(meta.proto) && !(ip->frag_off & bpf_htons(0x1FFF)) &&
            data + ETH_HLEN + sizeof(struct iphdr) + 4 <= data_end) {
            __be16 *ports = data + ETH_HLEN + sizeof(struct iphdr);
            meta.has_ports = 1;
            meta.rport = bpf_ntohs(ports[0]);
            meta.lport = bpf_ntohs(ports[1]);
        }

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
        meta.family = UPF_AF_INET6;
        meta.proto = ip6->nexthdr;
        __builtin_memcpy(meta.raddr, &ip6->saddr, 16);
        if (l4_has_ports(meta.proto) && data + ETH_HLEN + sizeof(struct ipv6hdr) + 4 <= data_end) {
            __be16 *ports = data + ETH_HLEN + sizeof(struct ipv6hdr);
            meta.has_ports = 1;
            meta.rport = bpf_ntohs(ports[0]);
            meta.lport = bpf_ntohs(ports[1]);
        }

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

    /* Audit C-4: the allow-list first (a matching filter forwards toward
     * its own GTP-U peer under its own counter), then the rule's action.
     * ACTION_REDIRECT is uplink-only; a downlink rule never carries it,
     * and would be dropped if it did. */
    __u8 action = val->action;
    __u32 counter_id = val->counter_id;
    __be32 peer_teid = val->sgw_teid_be;
    __be32 peer_ip = val->sgw_ip;
    struct upf_qer_state qos = val->qer;
    __u8 inner_dscp_enabled = val->inner_dscp_enabled;
    __u8 inner_dscp_value = val->inner_dscp_value;
    if (val->n_filters) {
        struct upf_filter *f = match_filters(val->filter_set, val->n_filters, &meta);
        if (f) {
            if (f->action != ACTION_FORWARD)
                return XDP_DROP;
            action = ACTION_FORWARD;
            counter_id = f->counter_id;
            peer_teid = f->teid_be;
            peer_ip = f->peer_ip;
            /* Audit M-15: the filter PDR's own QERs and marking, inner
             * marking included (the same FAR DSCP, as for a rule). */
            qos = f->qer;
            inner_dscp_enabled = f->qer.dscp_enabled;
            inner_dscp_value = f->qer.dscp_value;
        }
        data = (void *)(long)ctx->data;
        data_end = (void *)(long)ctx->data_end;
        if (data + ETH_HLEN > data_end)
            return XDP_DROP;
    }
    if (action == ACTION_DROP || action == ACTION_REDIRECT)
        return XDP_DROP;
    if (action != ACTION_FORWARD && action != ACTION_ENRICH)
        return XDP_PASS;

    /* Stage F Phase 14c: whether this frame is even eligible for the
     * enrichment redirect below — the actual TCP-port-80 check happens
     * later (after encapsulation, mirroring the frame shape the proxy
     * already parses). IPv6 downlink enrichment redirect is out of scope
     * this phase (see internal/dataplane/bpf.planSession's matching
     * v4-only override), hence the inner_is_v4_tcp gate. rx_queue_index
     * != ENRICH_REINJECT_SENTINEL excludes a frame the proxy is itself
     * re-injecting from being reclassified — see that constant's doc
     * comment; in the current design downlink frames never actually
     * re-enter this function (they are re-injected via the separate
     * xdp_reinject_tx program, not xdp_upf_gtpu_func), but the guard is
     * kept for defense in depth since both directions share one map's
     * ACTION_ENRICH value. */
    int enrich_candidate = (action == ACTION_ENRICH) && inner_is_v4_tcp &&
                            ctx->rx_queue_index != ENRICH_REINJECT_SENTINEL;

    /* Audit H-6: T-PDU length (the frame minus its Ethernet header —
     * the IP header bound check above guarantees it is present), the same
     * quantity the uplink path counts and polices. */
    __u64 tpdu_len = (__u64)(data_end - data) - ETH_HLEN;

    /* QER: Gate Status + MBR policing (Stage B Phase 7). */
    if (!qer_allow(&qos, tpdu_len))
        return XDP_DROP;

    struct upf_config *cfg = get_config();

    /* Resolve the outer route toward the SGW-U before mutating the packet:
     * bpf_fib_lookup needs concrete src/dst, which we already know from the
     * rule, not from (yet-unwritten) packet headers. */
    struct bpf_fib_lookup fib = {};
    fib.family = UPF_AF_INET;
    fib.l4_protocol = IPPROTO_UDP;
    fib.ipv4_src = val->local_ip;
    fib.ipv4_dst = peer_ip;
    fib.ifindex = ctx->ingress_ifindex;

    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc == BPF_FIB_LKUP_RET_NO_NEIGH) {
        request_neigh(&fib); /* audit M-10 */
        return XDP_DROP;
    }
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
    if (qos.dscp_enabled)
        tos = (__u8)((qos.dscp_value & 0x3f) << 2);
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
    new_ip->daddr = peer_ip;
    new_ip->check = ipv4_csum(new_ip, sizeof(struct iphdr));

    new_udp->source = bpf_htons(GTP_UDP_PORT);
    new_udp->dest = bpf_htons(GTP_UDP_PORT);
    new_udp->len = bpf_htons((__u16)(sizeof(struct udphdr) + GTP_HDR_LEN + inner_len));
    new_udp->check = 0; /* valid for IPv4 per RFC 768 */

    new_gtp->flags = GTP_VERSION_VAL | GTP_PT_FLAG;
    new_gtp->message_type = GTPU_G_PDU;
    new_gtp->message_length = bpf_htons((__u16)inner_len);
    new_gtp->teid = peer_teid;

    /* Inner (subscriber payload) marking (Stage B Phase 7): 3GPP defines
     * no Sxb wire IE for this — see the file header comment — it is
     * UPF-local behavior driven by the same per-rule QER/QCI config as
     * the outer marking above, applied to the original T-PDU that now
     * immediately follows the new outer headers. Stage E Phase 13b: the
     * inner packet's own family (is_v6, determined at classification
     * time above) decides which header shape sits at OUTER_HDR_LEN —
     * the outer GTP-U transport is always IPv4 regardless. */
    if (inner_dscp_enabled) {
        if (!is_v6 && data + OUTER_HDR_LEN + (int)sizeof(struct iphdr) <= data_end) {
            struct iphdr *inner_ip = data + OUTER_HDR_LEN;
            apply_dscp(inner_ip, inner_dscp_value);
        } else if (is_v6 && data + OUTER_HDR_LEN + (int)sizeof(struct ipv6hdr) <= data_end) {
            struct ipv6hdr *inner_ip6 = data + OUTER_HDR_LEN;
            apply_dscp_v6(inner_ip6, inner_dscp_value);
        }
    }

    /* Stage F Phase 14c (transport redesign): divert an ACTION_ENRICH
     * session's TCP/port-80 downlink traffic (the origin's
     * responses/ACKs) to the same proxy that handled the uplink
     * insertion, so it can adjust ACK numbers for the bytes it inserted
     * (internal/upf/enrichrunner.Runner.handleDownlink). This happens
     * *after* every step above (QER, FIB, DSCP marking, encapsulation) —
     * unlike the uplink redirect, which happens before any of that — so
     * this frame has already received identical treatment to any other
     * downlink flow; only the final transmit is replaced. bump_stats
     * runs here (not deferred to re-injection) because this frame does
     * not return through this program a second time at all: the proxy
     * re-injects the ACK-adjusted frame via the separate xdp_reinject_tx
     * program (a raw XDP_TX, see its own doc comment), never back
     * through xdp_upf_gtpu_func — so there is no double-count risk. */
    if (enrich_candidate) {
        if (data + OUTER_HDR_LEN + (int)sizeof(struct iphdr) + (int)sizeof(struct tcphdr) <= data_end) {
            struct tcphdr *inner_tcp = data + OUTER_HDR_LEN + sizeof(struct iphdr);
            if (inner_tcp->source == bpf_htons(80)) {
                __u64 len = (__u64)(data_end - data);
                __u32 copy_len = len > ENRICH_MAX_FRAME_LEN ? ENRICH_MAX_FRAME_LEN : (__u32)len;
                /* See the matching comment at the uplink ACTION_ENRICH
                 * site: barrier_var() forces clang to stop treating
                 * copy_len's nonzero-ness as provable, so the clamp
                 * below survives into real bytecode as an actual
                 * comparison instead of being dead-code-eliminated. */
                barrier_var(copy_len);
                if (copy_len < 1)
                    copy_len = 1;
                struct enrich_frame *rec = bpf_ringbuf_reserve(&upf_enrich_dl_rb, sizeof(*rec), 0);
                if (rec) {
                    if (bpf_xdp_load_bytes(ctx, 0, rec->data, copy_len) == 0) {
                        rec->len = copy_len;
                        bpf_ringbuf_submit(rec, 0);
                        bump_stats(counter_id, tpdu_len);
                        return XDP_DROP;
                    }
                    bpf_ringbuf_discard(rec, 0);
                }
                /* Ring buffer full/unavailable, or the load failed: fail
                 * open — fall through to the identical plain-forward
                 * transmit below rather than drop legitimate downlink
                 * traffic. */
            }
        }
        /* Not actually TCP/80 (inner_is_v4_tcp only confirmed the
         * protocol, not the port): fall through to the identical
         * plain-forward transmit below. */
    }

    bump_stats(counter_id, tpdu_len);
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

/* xdp_reinject_tx (header-enrichment transport redesign): the downlink
 * re-injection target. internal/upf/enrichrunner runs this program (not
 * xdp_upf_gtpu_func) via BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES) to
 * transmit an ACK-adjusted downlink frame the first pass through
 * handle_downlink already fully processed (QER, FIB, DSCP, GTP-U
 * encapsulation, correct destination MAC) — nothing here needs
 * reprocessing, only a raw transmit back out the interface named by the
 * live-frame call's ctx_in.ingress_ifindex (XDP_TX transmits back out the
 * interface a frame is considered to have arrived on — see the kernel's
 * live-frame-mode documentation). This program is never attached to any
 * real interface via link.AttachXDP; it only ever runs via BPF_PROG_RUN.
 * Deliberately NOT used for the uplink direction: a proxy-modified HTTP
 * request still needs xdp_upf_gtpu_func's real decap/FIB/QER/DSCP logic
 * before it can be forwarded, which this trivial program does not
 * provide (see ENRICH_REINJECT_SENTINEL's doc comment for that path).
 */
SEC("xdp")
int xdp_reinject_tx(struct xdp_md *ctx)
{
    return XDP_TX;
}

char __license[] SEC("license") = "GPL";
