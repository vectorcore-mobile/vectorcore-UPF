// Package policy implements the SMF's PCEF-side static local policy engine
// (Stage B Phase 7, TS 23.203 "Policy and charging control architecture").
//
// This package is deliberately a config lookup, not a decision engine: TS
// 23.401 Rel-15 §4.7.5 draws this exact line — "An EPS needs to [have]
// both PCEF and PCRF functionality to enable dynamic policy and charging
// control by means of installation of PCC rules based on user and service
// dimensions. However, an EPS may only [have] PCEF functionality in which
// case it shall [use] static po[licy...]" with an explicit NOTE: "The
// local configuration of PCEF static policy and charging control
// functionality is not subject to standardization." That NOTE is why this
// package's rule *format* (the APN policy config shape) is this project's
// own choice rather than a spec-derived wire concept, even though the
// values it enforces (QCI characteristics, APN-AMBR) are spec-defined.
//
// This package (and the SMF generally) never acts as a PCRF: no Diameter
// server, no dynamic rule-provisioning interface, nothing that decides
// policy on any other node's behalf. It only resolves this SMF's own
// locally-configured static rules against a session's already-known APN
// and peer-supplied Bearer QoS. Stage C's Gx client (not yet built) is
// what will eventually let a real PCRF (which, per this deployment, is
// converged into the operator's HSS) drive these values dynamically —
// this package's Resolve function is the seam that work will extend, not
// replace.
package policy

// QCICharacteristics is one row of TS 23.203 Rel-15 Table 6.1.7-A
// ("Standardized QCI characteristics"), extracted from
// docs/specs/23203-f50.doc (antiword silently drops this table's numeric
// cells — same documented deviation as TS 24.008's PCO table, see
// internal/gtpv2/pco's package doc comment; `strings -e s -n 1` was used
// instead, see docs/compliance/phase7-local-pcc-policy.md).
type QCICharacteristics struct {
	// GBR is true for a GBR (Guaranteed Bit Rate) QCI, false for Non-GBR.
	GBR bool
	// PriorityLevel: "the lowest Priority level value corresponds to the
	// highest Priority" (TS 23.203 §6.1.7.3).
	PriorityLevel float64
	// PacketDelayBudgetMillis is the Packet Delay Budget in milliseconds.
	PacketDelayBudgetMillis int
	// PacketErrorLossRateExponent is the PELR expressed as the exponent of
	// a power of ten (e.g. -2 for 10^-2).
	PacketErrorLossRateExponent int
	// ExampleServices is Table 6.1.7-A's non-normative "Example Services"
	// column, kept only for operator-facing documentation/logging value.
	ExampleServices string
}

// StandardQCITable is TS 23.203 Rel-15 Table 6.1.7-A, verbatim. Only the
// QCIs actually reachable by this project's scope (Stage A/B: EPC,
// non-Mission-Critical, non-V2X) are exercised by any code path today, but
// the full standardized table is recorded here rather than a partial
// subset, since it costs nothing extra and avoids silently misrepresenting
// "QCI not in our table" as "QCI not defined by 3GPP" for QCIs this
// project simply doesn't use yet (65-70/75/79/80: MCPTT/MC Video/V2X).
//
// Table 6.1.7-B (QCI 82+, IIoT/URLLC characteristics introduced for later
// releases' low-latency use cases) is out of this table/project's scope —
// TS 23.203 v15.5.0 §6.1.7.2 explains Part B differs from Part A only in
// PELR-calculation semantics and adds Maximum Data Burst Volume/Data Rate
// Averaging Window columns for a different, non-EPC-default set of QCIs;
// this project has no IIoT/URLLC feature on its roadmap, so Table 6.1.7-B
// is DEFERRED, not silently dropped — see
// docs/compliance/phase7-local-pcc-policy.md.
var StandardQCITable = map[uint8]QCICharacteristics{
	1:  {GBR: true, PriorityLevel: 2, PacketDelayBudgetMillis: 100, PacketErrorLossRateExponent: -2, ExampleServices: "Conversational Voice"},
	2:  {GBR: true, PriorityLevel: 4, PacketDelayBudgetMillis: 150, PacketErrorLossRateExponent: -3, ExampleServices: "Conversational Video (Live Streaming)"},
	3:  {GBR: true, PriorityLevel: 3, PacketDelayBudgetMillis: 50, PacketErrorLossRateExponent: -3, ExampleServices: "Real Time Gaming, V2X messages"},
	4:  {GBR: true, PriorityLevel: 5, PacketDelayBudgetMillis: 300, PacketErrorLossRateExponent: -6, ExampleServices: "Non-Conversational Video (Buffered Streaming)"},
	5:  {GBR: false, PriorityLevel: 1, PacketDelayBudgetMillis: 100, PacketErrorLossRateExponent: -6, ExampleServices: "IMS Signalling"},
	6:  {GBR: false, PriorityLevel: 6, PacketDelayBudgetMillis: 300, PacketErrorLossRateExponent: -6, ExampleServices: "Video (Buffered Streaming), TCP-based (www, e-mail, chat, ftp, p2p, progressive video, etc.)"},
	7:  {GBR: false, PriorityLevel: 7, PacketDelayBudgetMillis: 100, PacketErrorLossRateExponent: -3, ExampleServices: "Voice, Video (Live Streaming), Interactive Gaming"},
	8:  {GBR: false, PriorityLevel: 8, PacketDelayBudgetMillis: 300, PacketErrorLossRateExponent: -6, ExampleServices: "Video (Buffered Streaming), TCP-based (www, e-mail, chat, ftp, p2p, progressive video, etc.)"},
	9:  {GBR: false, PriorityLevel: 9, PacketDelayBudgetMillis: 300, PacketErrorLossRateExponent: -6, ExampleServices: "Video (Buffered Streaming), TCP-based (www, e-mail, chat, ftp, p2p, progressive video, etc.) — default bearer for non-privileged subscribers (NOTE 6)"},
	65: {GBR: true, PriorityLevel: 0.7, PacketDelayBudgetMillis: 75, PacketErrorLossRateExponent: -2, ExampleServices: "Mission Critical user plane Push To Talk voice (e.g. MCPTT)"},
	66: {GBR: true, PriorityLevel: 2, PacketDelayBudgetMillis: 100, PacketErrorLossRateExponent: -2, ExampleServices: "Non-Mission-Critical user plane Push To Talk voice"},
	67: {GBR: true, PriorityLevel: 1.5, PacketDelayBudgetMillis: 100, PacketErrorLossRateExponent: -3, ExampleServices: "Mission Critical Video user plane"},
	69: {GBR: false, PriorityLevel: 0.5, PacketDelayBudgetMillis: 60, PacketErrorLossRateExponent: -6, ExampleServices: "Mission Critical delay sensitive signalling (e.g. MC-PTT signalling, MC Video signalling)"},
	70: {GBR: false, PriorityLevel: 5.5, PacketDelayBudgetMillis: 200, PacketErrorLossRateExponent: -6, ExampleServices: "Mission Critical Data (example services same as QCI 6/8/9)"},
	75: {GBR: true, PriorityLevel: 2.5, PacketDelayBudgetMillis: 50, PacketErrorLossRateExponent: -2, ExampleServices: "V2X messages"},
	79: {GBR: false, PriorityLevel: 6.5, PacketDelayBudgetMillis: 50, PacketErrorLossRateExponent: -2, ExampleServices: "V2X messages"},
	80: {GBR: false, PriorityLevel: 6.8, PacketDelayBudgetMillis: 10, PacketErrorLossRateExponent: -6, ExampleServices: "Low latency eMBB applications (TCP/UDP-based); Augmented Reality"},
}

// LookupQCI returns QCI's standardized characteristics, and whether qci is
// a value TS 23.203 Rel-15 Table 6.1.7-A defines.
func LookupQCI(qci uint8) (QCICharacteristics, bool) {
	c, ok := StandardQCITable[qci]
	return c, ok
}
