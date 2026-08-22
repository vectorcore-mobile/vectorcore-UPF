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
type AMBR struct {
	UL uint64 // kbps, 0 = unlimited (no local ceiling configured)
	DL uint64
}

// Rule is one APN's static PCEF policy, resolved entirely from this SMF's
// own local config (internal/config/smf.APNConfig) — never from a PCRF
// (see this package's doc comment). QCI/ARP for the default bearer are
// NOT part of this Rule: TS 23.401 §4.7.3 places the default bearer's QCI
// and ARP in "the HSS['s]... 'EPS subscribed QoS profile'", delivered to
// this SMF verbatim via the SGW's Create Session Request's Bearer QoS IE
// (already handled since Stage A Phase 2, see internal/smf/session.
// BearerQoS) — this project does not re-decide them locally, since doing
// so would mean inventing subscription data this SMF was never given
// (exactly the PCRF-shaped behavior this phase must not build).
type Rule struct {
	AMBR AMBR
	// DSCPByQCI maps a QCI value to the operator-chosen DSCP (0-63) to
	// mark packets on bearers using that QCI, both on the outer GTP-U
	// transport header (TS 29.244 §8.2.12 Transport Level Marking IE,
	// extending Stage A's flat/global-only outer marking to be per-QCI)
	// and, as UPF-local behavior with no corresponding wire IE (3GPP does
	// not define a Sxb IE for inner/subscriber-payload marking), on the
	// inner subscriber IP packet. A QCI absent from this map gets no
	// marking of either kind — this project ships no built-in QCI->DSCP
	// defaults (see DSCPForQCI's doc comment).
	DSCPByQCI map[uint8]uint8

	// DedicatedBearer is this APN's static dedicated-bearer trigger (Stage
	// B Phase 8), or nil if this APN never creates one. Per this phase's
	// documented scope cut, at most one dedicated bearer per APN/session
	// is supported — the SMF always requests it right after a session's
	// default bearer is established (see internal/smf/gtpc.Handler), never
	// in response to any dynamic trigger (no Gx, no PCRF — the same hard
	// boundary as Phase 7's local policy engine).
	DedicatedBearer *DedicatedBearerRule

	// HeaderEnrichment is this APN's static header-enrichment rule (Stage F
	// Phase 14), or the zero value (Enabled=false) if this APN never
	// enriches uplink HTTP traffic. Same "local operator config, never a
	// PCRF/dynamic decision" framing as everything else in this package —
	// TS 29.244 §5.2.3/§8.2.67 defines the wire mechanism (a Header
	// Enrichment IE on the uplink FAR), not which APNs use it or what value
	// to insert; that is this project's own config surface, matching
	// Cisco StarOS's xheader-format/charging-action model design
	// discussed for this phase (a named header + a source attribute).
	HeaderEnrichment HeaderEnrichmentRule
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

// EffectiveMBR resolves the QER MBR (kbps) to enforce for a default
// bearer, given the peer-supplied bearer-level MBR from the Create
// Session Request's Bearer QoS IE (mbrUL/mbrDL — 0 if the SGW/MME sent
// none, common for a non-GBR default bearer, see TS 23.401 §4.7.3: bearer
// MBR/GBR are GBR-bearer concepts, AMBR is what governs non-GBR bearers)
// and this Rule's local APN-AMBR ceiling. Returns (0, 0, false) if
// neither source specifies a limit (unlimited — no MBR enforcement
// action, so the caller must omit the QER's MBR IE per its C
// conditionality). When both are set, the smaller (stricter) value wins,
// matching TS 23.401 §4.7.3's "the PDN GW, based on local policy" acting
// as a cap on the subscribed/peer-signaled value, not a blind override.
func (r Rule) EffectiveMBR(peerMBRUL, peerMBRDL uint64) (ul, dl uint64, set bool) {
	ul = capNonZero(peerMBRUL, r.AMBR.UL)
	dl = capNonZero(peerMBRDL, r.AMBR.DL)
	return ul, dl, ul != 0 || dl != 0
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
