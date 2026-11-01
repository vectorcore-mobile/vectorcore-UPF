package policy

// AMBR holds an APN-AMBR ceiling in kbps for uplink/downlink, applied per
// TS 23.401 Rel-15 §4.7.3 ("The subscribed APN-AMBR is a subscription
// parameter stored per APN in the HSS, which applies as APN-AMBR unless
// the APN-AMBR is modified by the MME... or the PDN GW, based on local
// policy") and TS 29.244 Rel-15 Table 7.5.2.5-1's Create QER MBR
// conditional text ("For EPC, this IE may be set to the value of: the
// APN-AMBR, for a QER that is referenced by all the PDRs of the non-GBR
// bearers of a PDN connection" — this project's default bearer is always
// non-GBR, so its single QER's MBR is exactly the APN-AMBR ceiling).
//
// As of the local_policy restructure, AMBR is never a standing/always-on
// per-APN value — it only exists inside a named FallbackPolicy, applied
// when Gx CCR-I fails and the session's APN opted into that named policy
// (internal/smf/attach.Establish). A real SMF (confirmed against
// /usr/src/open5gs, which carries no static AMBR/QCI config anywhere —
// those values come exclusively from Gx) does not treat a locally
// configured AMBR ceiling as a standing policy independent of Gx.
type AMBR struct {
	UL uint64 // kbps, 0 = unlimited (no local ceiling configured)
	DL uint64
}

// EffectiveMBR resolves the QER MBR (kbps) to enforce for a default
// bearer, given the peer-supplied bearer-level MBR from the Create
// Session Request's Bearer QoS IE (mbrUL/mbrDL — 0 if the SGW/MME sent
// none, common for a non-GBR default bearer, see TS 23.401 §4.7.3: bearer
// MBR/GBR are GBR-bearer concepts, AMBR is what governs non-GBR bearers)
// and this AMBR's own ceiling. Returns (0, 0, false) if neither source
// specifies a limit (unlimited — no MBR enforcement action, so the caller
// must omit the QER's MBR IE per its C conditionality). When both are
// set, the smaller (stricter) value wins, matching TS 23.401 §4.7.3's
// "the PDN GW, based on local policy" acting as a cap on the
// subscribed/peer-signaled value, not a blind override. Only meaningful
// as part of a FallbackPolicy (see that type's doc comment) — a session
// with no fallback in effect uses the peer-signaled MBR unmodified.
func (a AMBR) EffectiveMBR(peerMBRUL, peerMBRDL uint64) (ul, dl uint64, set bool) {
	ul = capNonZero(peerMBRUL, a.UL)
	dl = capNonZero(peerMBRDL, a.DL)
	return ul, dl, ul != 0 || dl != 0
}

// Rule is one APN's always-on local marking/enrichment configuration,
// resolved entirely from this SMF's own local config
// (internal/config/smf.APNConfig) — never from a PCRF (see this package's
// doc comment). Applied to every session on the APN regardless of Gx
// status (enabled, disabled, succeeded, or failed) — unlike FallbackPolicy
// below, which only applies when Gx CCR-I fails. QCI/ARP for the default
// bearer are NOT part of this Rule: TS 23.401 §4.7.3 places the default
// bearer's QCI and ARP in "the HSS['s]... 'EPS subscribed QoS profile'",
// delivered to this SMF verbatim via the SGW's Create Session Request's
// Bearer QoS IE (already handled since Stage A Phase 2, see
// internal/smf/session.BearerQoS) — this project does not re-decide them
// locally, since doing so would mean inventing subscription data this SMF
// was never given (exactly the PCRF-shaped behavior this phase must not
// build).
type Rule struct {
	// DSCPByQCI maps a QCI value to the operator-chosen DSCP (0-63) to
	// mark packets on bearers using that QCI, both on the outer GTP-U
	// transport header (TS 29.244 §8.2.12 Transport Level Marking IE,
	// extending Stage A's flat/global-only outer marking to be per-QCI)
	// and, as UPF-local behavior with no corresponding wire IE (3GPP does
	// not define a Sxb IE for inner/subscriber-payload marking), on the
	// inner subscriber IP packet. A QCI absent from this map gets no
	// marking of either kind — this project ships no built-in QCI->DSCP
	// defaults (see DSCPForQCI's doc comment). Orthogonal to the
	// local_policy fallback mechanism: marking needs to happen based on
	// whatever QCI is actually in use on a bearer, regardless of whether
	// that QCI came from Gx or a FallbackPolicy, so it stays a standalone
	// always-on per-APN lookup rather than living inside FallbackPolicy.
	DSCPByQCI map[uint8]uint8

	// HeaderEnrichment is this APN's static header-enrichment rule (Stage F
	// Phase 14), or the zero value (Enabled=false) if this APN never
	// enriches uplink HTTP traffic. Same "local operator config, never a
	// PCRF/dynamic decision" framing as everything else in this package —
	// TS 29.244 §5.2.3/§8.2.67 defines the wire mechanism (a Header
	// Enrichment IE on the uplink FAR), not which APNs use it or what value
	// to insert; that is this project's own config surface, matching
	// Cisco StarOS's xheader-format/charging-action model design
	// discussed for this phase (a named header + a source attribute).
	// Also always-on/independent of the local_policy fallback mechanism —
	// unrelated to what happens when Gx fails.
	HeaderEnrichment HeaderEnrichmentRule
}

// FallbackPolicy is a named local policy profile an APN can opt into for
// use when Gx CCR-I fails (internal/config/smf's `local_policy` map,
// referenced by an APN's `fallback_local_policy`). Not a standing/always-
// on policy the way Rule above is — this only takes effect inside
// internal/smf/attach.Establish's Gx-CCR-I-failure branch, and only when
// the session's APN named a FallbackPolicy at all (the default, an APN
// with no fallback_local_policy set, is unconditional rejection —
// Cause=System Failure — unchanged from the prior "no fallback" decision).
//
// Design settled directly with the user: modeled in spirit on RFC 4006
// §5.7's Credit-Control-Failure-Handling (CCFH) AVP ("may be received from
// the Diameter home AAA server, from the credit-control server, or may be
// configured locally" — CONTINUE/TERMINATE/RETRY_AND_TERMINATE), but this
// is this project's own simpler, local-only mechanism — it does not
// negotiate or receive a CCFH value from the PCRF/OCS, it is purely a
// local operator opt-in per APN. Confirmed against /usr/src/open5gs (a
// real reference SMF) that a standing/always-on local PCC config
// independent of Gx is not how a real SMF behaves — this narrower,
// explicitly-opt-in-per-APN, Gx-failure-only mechanism is what remains of
// Stage B's original static PCC design after that finding.
type FallbackPolicy struct {
	AMBR AMBR
	// DedicatedBearer is this fallback policy's dedicated-bearer trigger,
	// or nil if using this policy never creates one. It becomes one PCC
	// rule (DedicatedBearerRule.Rule) bound like a Gx rule (audit M-15).
	DedicatedBearer *DedicatedBearerRule
}

// HeaderEnrichmentRule is one APN's static header-enrichment specification
// (Stage F Phase 14). Match scope is fixed at uplink TCP port 80
// (cleartext HTTP) — no per-destination-host matching, since this is
// intended for a dedicated MMSC-facing APN, not general internet (design
// decision, not a spec requirement — TS 29.244 places no port restriction
// on Header Enrichment, this project's own dataplane architecture does,
// see ebpf/xdp_upf_gtpu.c's ACTION_ENRICH comment).
type HeaderEnrichmentRule struct {
	Enabled bool
	// HeaderName is the HTTP header field name to insert, e.g.
	// "X-WAP-Network-Client-MSISDN" — operator-configured, not spec-fixed
	// (TS 29.244 §8.2.67's NOTE: header name/value "shall comply with the
	// HTTP header field format", nothing more specific).
	HeaderName string
	// SourceAttribute names which session attribute supplies the header's
	// value. Only SourceAttributeMSISDN is implemented this phase — the
	// type exists so a second source attribute could be added later
	// without a rewrite (mirroring Cisco's "variable bearer mdn" being one
	// of several possible bound variables), not because this phase needs
	// more than one.
	SourceAttribute SourceAttribute
}

// SourceAttribute is a session attribute a HeaderEnrichmentRule can source
// its header value from.
type SourceAttribute uint8

const (
	// SourceAttributeMSISDN sources the header value from the session's
	// MSISDN (internal/smf/session.Session.MSISDN) — the only source
	// attribute this phase implements.
	SourceAttributeMSISDN SourceAttribute = iota
)

// DedicatedBearerRule is one APN's static dedicated-bearer specification.
// QCI/ARP here are genuinely locally decided (unlike the default bearer's
// QCI/ARP, which come from the HSS via the peer's Bearer QoS IE per
// Rule's doc comment) — TS 23.401 §4.7.3's "PDN GW, based on local
// policy" framing for dedicated bearers is exactly this: the PCEF itself
// originates a dedicated bearer's QoS when acting without a PCRF.
type DedicatedBearerRule struct {
	QCI uint8
	// ARP fields per TS 29.274 §8.15's Bearer QoS PCI/PL/PVI encoding,
	// reused directly since this is what internal/gtpv2/ie.NewBearerQoS
	// already expects.
	PCI, PVI uint8
	PL       uint8

	// GBRULKbps/GBRDLKbps: non-zero marks this a GBR bearer (QCI's
	// standardized characteristics — see qci.go — should agree, but this
	// package does not cross-validate the two; that is an operator config
	// error to catch at config-validation time, not a runtime decision).
	GBRULKbps, GBRDLKbps uint64
	// MBRULKbps/MBRDLKbps: 0 means "use the GBR value" for a GBR bearer
	// (TS 23.401 §4.7.3: MBR >= GBR, MBR defaults to GBR when unset), or
	// unlimited for a non-GBR dedicated bearer.
	MBRULKbps, MBRDLKbps uint64

	// Filter is this bearer's TFT/SDF classification — this project's
	// documented single-packet-filter scope cut (internal/gtpv2/tft).
	HasProtocol   bool
	Protocol      uint8
	HasRemotePort bool
	RemotePort    uint16
	Direction     uint8 // tft.Direction* — which traffic direction(s) this filter governs
}

// DSCPForQCI returns the configured DSCP for qci and whether one is
// configured. This project deliberately does not ship a built-in
// QCI->DSCP default table: TS 23.203 defines QCI *characteristics*
// (resource type, priority, delay budget, loss rate — see
// StandardQCITable in qci.go), not a DSCP/DiffServ PHB mapping, and TS
// 23.401 §4.7.5's NOTE states static PCEF policy "is not subject to
// standardization" — inventing a default here would misrepresent operator
// config as a spec-derived constant, a C16/C19 violation.
func (r Rule) DSCPForQCI(qci uint8) (uint8, bool) {
	d, ok := r.DSCPByQCI[qci]
	return d, ok
}

// capNonZero returns the smaller of peer/local when both are non-zero,
// whichever one is non-zero when only one is set, or 0 (unlimited) when
// neither is set.
func capNonZero(peer, local uint64) uint64 {
	switch {
	case peer == 0:
		return local
	case local == 0:
		return peer
	case local < peer:
		return local
	default:
		return peer
	}
}
