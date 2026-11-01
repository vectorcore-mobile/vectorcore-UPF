// Package pfcpserver implements the UPF's PFCP server-side role per TS
// 29.244 Rel-15: Association Setup, Heartbeat, and PDR+FAR-only Session
// Establishment/Modification/Deletion. Per CLAUDE.md rule C21, the
// session/PDR/FAR state here is the authoritative policy model — there is
// no XDP/eBPF dataplane yet (Stage A Phase 4), and nothing in this
// package may be mistaken for BPF map state. This package moves zero
// packets; it only maintains PFCP-driven control state.
package pfcpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
	"vectorcore-upf/internal/upf/seid"
	"vectorcore-upf/internal/upf/teid"
)

// PDR is this UPF's stored view of one Packet Detection Rule, per TS
// 29.244 Rel-15 Table 7.5.2.2-1/7.5.2.2-2.
type PDR struct {
	ID                 uint16
	Precedence         uint32
	SourceInterface    uint8
	LocalTEID          uint32     // non-zero if the PDI's F-TEID requested CHOOSE and this UPF allocated it (uplink PDR)
	UEIP               netip.Addr // valid if the PDI matched by UE IP Address instead (downlink PDR)
	UEIPv6             netip.Addr // Stage E Phase 13: the same PDR's IPv6 address, when the session is IPv6/IPv4v6
	OuterHeaderRemoval bool
	FARID              uint32
	// QERIDs are this PDR's associated QERs (Table 7.5.2.2-1's QER ID, C:
	// "This IE shall be present if a QoS enforcement or QoS marking action
	// shall be applied to packets matching this PDR. When present, this IE
	// shall contain the QER IDs to be associated to the PDR. Several IEs
	// within the same IE type may be present to represent a list of QERs
	// to be associated to the PDR." — Stage B Phase 7; a list since audit
	// M-3, e.g. a bearer QER and the session's APN-AMBR QER). Empty means
	// no QER is associated.
	QERIDs []uint32
	// HasSDFFilter/SDFFilter is the PDI's optional SDF Filter (Table
	// 7.5.2.2-2's SDF Filter, O: "If present, this IE shall identify the
	// SDF filter to match for the incoming packet" — Stage B Phase 8's
	// downlink-classification fix-up). Absent (HasSDFFilter=false) means
	// this PDR matches on UE IP alone (the default bearer's downlink PDR);
	// present means a dedicated bearer's protocol/remote-port
	// classification (see internal/pfcp/ie.SDFFilter's doc comment).
	HasSDFFilter bool
	SDFFilter    ie.SDFFilter
	// URRID is this PDR's associated URR (Stage C Phase 10), Table
	// 7.5.2.2-1's URR ID, C: "This IE shall be present if a measurement
	// action shall be applied to packets matching this PDR." 0 means no
	// URR is associated (0 is never a valid URR ID in this codebase's
	// allocation, same convention as QERID above).
	URRID uint32
	// HasQFI/QFI (Stage G Phase 15, N4) is the PDI's optional QFI, Table
	// 7.5.2.2-2, O: "If present, this IE shall identify the QoS Flow
	// Identifier to match for the incoming packet" — 5GC uplink QoS flow
	// binding verification (TS 29.244 §5.2.1). Not usable via any access
	// front-end yet (no N1/N2 exists) — see internal/pfcp/ie/n4.go's
	// package doc comment.
	HasQFI bool
	QFI    uint8
	// TrafficEndpointID/HasTrafficEndpoint (audit C-4) is the PDI's
	// Traffic Endpoint ID (Table 7.5.2.2-2, C: "This IE may be present if
	// the UP function has indicated the support of PDI optimization"). The
	// PDR's LocalTEID is then the Traffic Endpoint's, owned by the
	// Traffic Endpoint (TS 29.244 §5.2.1A.2), not by this PDR.
	HasTrafficEndpoint bool
	TrafficEndpointID  uint8
}

// TrafficEndpoint is a PDI optimization Traffic Endpoint (TS 29.244
// Rel-15 §5.2.1A.2, Table 7.5.2.7-1; audit C-4): information common to
// several PDRs, here the UPF-allocated local F-TEID that later PDRs share.
// §5.2.1A.2: "If F-TEID allocation is performed in the UP function, the
// UP function shall allocate and store the F-TEID associated to the
// Traffic Endpoint."
type TrafficEndpoint struct {
	ID        uint8
	LocalTEID uint32 // 0 if the Create Traffic Endpoint carried no Local F-TEID
	UEIP      netip.Addr
	UEIPv6    netip.Addr
}

// QER is this UPF's stored view of one QoS Enforcement Rule, per TS
// 29.244 Rel-15 Table 7.5.2.5-1 (Stage B Phase 7).
type QER struct {
	ID     uint32
	Gate   ie.GateStatus
	HasMBR bool
	MBR    ie.BitRate // kbps; only meaningful when HasMBR
	// HasGBR/GBR (Stage B Phase 8 — GBR-class dedicated bearers) per TS
	// 29.244 Rel-15 Table 7.5.2.5-1: GBR "shall be present if a GBR has
	// been authorized for the QER".
	HasGBR bool
	GBR    ie.BitRate
	// HasQFI/QFI (Stage G Phase 15, N4) per TS 29.244 Rel-15 Table
	// 7.5.2.5-1's "QoS flow identifier" row (IE type QFI), C: "This IE
	// shall be present if the QoS flow identifier shall be inserted by
	// the UP function" — 5GC downlink QoS flow marking (TS 29.244
	// §5.2.1: "the CP function may provide QFI in a QER for downlink
	// marking"). Not usable via any access front-end yet (no N1/N2
	// exists) — see internal/pfcp/ie/n4.go's package doc comment.
	HasQFI bool
	QFI    uint8
}

// FAR is this UPF's stored view of one Forwarding Action Rule, per TS
// 29.244 Rel-15 Table 7.5.2.3-1/7.5.2.3-2.
type FAR struct {
	ID            uint32
	ApplyAction   uint8
	DestInterface uint8
	HasOHC        bool
	OHCDesc       uint16
	OHCTEID       uint32
	OHCIPv4       netip.Addr
	// NetworkInstance is the Forwarding Parameters' optional Network
	// Instance (TS 29.244 Rel-15 §8.2.4/Table 7.5.2.3-2), empty if absent.
	// This UPF uses it only to pick a local SGi interface (see
	// handleSessionEstablishment's validation against
	// s.supportedNetworkInstances) — it is not forwarded into any BPF map
	// entry (see internal/dataplane/bpf.Compiler's doc comment on why
	// uplink egress needs no stored interface identifier).
	NetworkInstance string
	// HasTransportLevelMarking/DSCP is the Forwarding Parameters' optional
	// Transport Level Marking (TS 29.244 Rel-15 §8.2.12, Stage B Phase 7)
	// — the DSCP this SMF's local QCI-driven policy resolved for this
	// bearer (internal/smf/policy). internal/dataplane/bpf.Compiler
	// applies it both to the outer GTP-U header this FAR creates and, as
	// UPF-local behavior beyond what this IE itself specifies (see
	// ebpf/xdp_upf_gtpu.c's file header comment), to the inner subscriber
	// IP packet.
	HasTransportLevelMarking bool
	DSCP                     uint8
	// HasHeaderEnrichment/HeaderEnrichment (Stage F Phase 14, TS 29.244
	// Rel-15 §5.2.3/§8.2.67) is the Forwarding Parameters' optional Header
	// Enrichment content for uplink FARs — the SMF already resolved the
	// operator-configured header name and the session's source attribute
	// value (e.g. MSISDN, per internal/smf/policy's per-APN rule) before
	// sending it; this UPF never looks up subscriber data itself (rule
	// C2/C21 — the SMF is the APN/subscriber-data authority, PFCP state is
	// authoritative). internal/dataplane/bpf.Compiler reads this to decide
	// whether an uplink PDR's port-80 TCP traffic gets XDP_REDIRECTed to
	// the enrichment proxy instead of the normal fast forwarding path.
	HasHeaderEnrichment bool
	HeaderEnrichment    ie.HeaderEnrichment
	// HasRedirect/Redirect (audit C-4) is the Forwarding Parameters'
	// Redirect Information (Table 7.5.2.3-2, C: "This IE shall be present
	// if the UP function is required to enforce traffic redirection
	// towards a redirect destination provided by the CP function"; TS
	// 29.244 §5.4.7). internal/dataplane/bpf.Compiler compiles an uplink
	// PDR using such a FAR to the HTTP redirect action, answered by
	// internal/upf/redirect.
	HasRedirect bool
	Redirect    ie.RedirectInformation
}

// Session is one PFCP session's full state, keyed by this UPF's own SEID
// (the "UP-SEID" the CP function is given at establishment and must use
// as the header SEID on every subsequent request for this session, per TS
// 29.244 Rel-15 §7.2.2.4.1: "the SEID... set... to the SEID value provided
// by the corresponding receiving entity").
type Session struct {
	UPSEID uint64
	CPSEID uint64
	CPAddr netip.Addr
	PDRs   map[uint16]*PDR
	FARs   map[uint32]*FAR
	QERs   map[uint32]*QER
	// URRs (Stage C Phase 10) is this session's Usage Reporting Rules,
	// keyed by URR ID.
	URRs map[uint32]*URR
	// TrafficEndpoints (audit C-4) is this session's PDI optimization
	// Traffic Endpoints, keyed by Traffic Endpoint ID.
	TrafficEndpoints map[uint8]*TrafficEndpoint
	// CPPFCPReportAddr is the SMF's PFCP UDP source address observed on
	// this session's own Session Establishment Request — used to
	// originate an async Session Report Request (this Session has no live
	// inbound request to reply on when a Volume Quota/Threshold is
	// crossed, same problem internal/smf/gtpc.Handler's async RAR-
	// triggered Create Bearer Request solved in Stage C Phase 9b). Not
	// CPAddr (from the CP F-SEID IE, which carries no port) — the actual
	// observed UDP source, matching Phase 9b's own reasoning for
	// preferring the live socket address over a wire-carried IP-only
	// field.
	CPPFCPReportAddr *net.UDPAddr
}

// URR is this UPF's stored view of one Usage Reporting Rule, per TS
// 29.244 Rel-15 Table 7.5.2.4-1 (Stage C Phase 10). Scope cut per
// internal/pfcp/ie/urr.go's package doc comment: volume-only measurement,
// Volume Threshold/Quota only (no time/event-based reporting).
//
// Measurement arithmetic follows TS 29.244 Rel-15 §5.2.2.3.1 (see
// docs/compliance/charging-usage-reporting-fixes.md):
//   - Usage is measured "since the last usage report": "Upon generating a
//     usage report for a URR towards the CP function, the UP function
//     shall: - reset its ongoing measurement counts for the related URR".
//     ReportBaselineUL/DL hold the BPF counter values at that reset.
//   - The Volume Threshold is checked against usage since the last report.
//   - A Volume Quota is checked against usage since QuotaBaseline, which
//     is the last report point at the moment the quota was provisioned —
//     NOTE 1: "The UP function determines when to send its next usage
//     report to the CP function by deducting from the newly provisioned
//     threshold or quota the traffic it has forwarded since its last usage
//     report." A later threshold report does not move it (Annex C.2.1.1
//     step 3: after the 90 Mbyte threshold report, "The UP function
//     continues to pass on traffic until reaching the Volume Quota (i.e.
//     an extra 10 Mbytes of traffic can be passed on)").
type URR struct {
	ID uint32
	// HasThreshold/Threshold and HasQuota/Quota are this URR's configured
	// Volume Threshold/Quota (Table 7.5.2.4-1's C conditions).
	HasThreshold bool
	Threshold    ie.Volume
	HasQuota     bool
	Quota        ie.Volume
	// ReportBaselineUL/DL are the URR's uplink/downlink BPF counter totals
	// at the last usage report (or URR creation).
	ReportBaselineUL, ReportBaselineDL uint64
	// RetiredUL/RetiredDL are the final counter values of PDRs that
	// referenced this URR and have been removed (Remove PDR in a Session
	// Modification — a dedicated bearer's release, or the old access leg's
	// uplink PDR after an access handover, audit M-2). urrCounts adds them
	// in, so the URR's totals never go backwards and the traffic a removed
	// PDR carried since the last report is still measured — §5.2.2.3.1:
	// the UP function reports "the traffic usage ... since the last usage
	// report".
	RetiredUL, RetiredDL uint64
	// QuotaBaseline is the URR's total counter value from which the
	// current Quota is measured (see the type doc comment).
	QuotaBaseline uint64
	// QuotaExhausted is set once usage since QuotaBaseline reaches Quota:
	// §5.2.2.2.1 "the Volume Quota IE, to request the UP function to stop
	// forwarding packets ... when the measured traffic reaches the quota".
	// It is PFCP-level state (rule C21); internal/dataplane/bpf.Compiler
	// derives a DROP action for every PDR associated with an exhausted
	// URR. Cleared only by a new Volume Quota in an Update URR.
	QuotaExhausted bool
	// QuotaActionFARID (audit C-4) is the URR's FAR ID for Quota Action
	// (Table 7.5.2.4-1/7.5.4.4), 0 if none: "the identifier of the
	// substitute FAR the UP function shall apply, for the traffic
	// associated to this URR, when exhausting any of these quotas"
	// (§5.2.2.2.1). internal/dataplane/bpf.Compiler compiles an exhausted
	// URR's PDRs with this FAR instead of DROP.
	QuotaActionFARID uint32
	// LastReportAt is when the current measurement period started — the
	// next usage report's Start Time (Table 7.5.8.3-1/7.5.7.2-1).
	LastReportAt time.Time
	// NextURSEQN is this URR's next Usage Report sequence number —
	// §5.2.2.3.1: "The UR-SEQN ... shall be set to "0" for the first Usage
	// Report and incremented for every subsequent Usage Report generated
	// by the UP function for the URR." Only read/advanced under s.mu.
	NextURSEQN uint32
}

// buildURRFromCreateURR decodes one Create URR grouped IE per TS 29.244
// Rel-15 Table 7.5.2.4-1. M: URR ID, Measurement Method, Reporting
// Triggers — this project only validates URR ID is present and decodable
// (Measurement Method/Reporting Triggers are accepted but not
// re-validated against this project's VOLUM/VOLTH+VOLQU-only scope,
// matching rule C1's "C-IEs must not be rejected" spirit extended
// pragmatically to M-IEs whose content this project doesn't act on).
func buildURRFromCreateURR(curr *ie.IE) (*URR, error) {
	children, err := curr.Children()
	if err != nil {
		return nil, fmt.Errorf("Create URR: %w", err)
	}
	urrIDIE := ie.Find(children, ie.TypeURRID)
	if urrIDIE == nil {
		return nil, fmt.Errorf("Create URR missing mandatory URR ID (Table 7.5.2.4-1)")
	}
	urrID, err := urrIDIE.URRIDValue()
	if err != nil {
		return nil, err
	}
	u := &URR{ID: urrID, LastReportAt: time.Now()}
	if thIE := ie.Find(children, ie.TypeVolumeThreshold); thIE != nil {
		v, err := thIE.VolumeThresholdValue()
		if err != nil {
			return nil, fmt.Errorf("Create URR Volume Threshold: %w", err)
		}
		u.HasThreshold = true
		u.Threshold = v
	}
	if qIE := ie.Find(children, ie.TypeVolumeQuota); qIE != nil {
		v, err := qIE.VolumeQuotaValue()
		if err != nil {
			return nil, fmt.Errorf("Create URR Volume Quota: %w", err)
		}
		u.HasQuota = true
		u.Quota = v
		// §5.2.2.3.1: "At receiving a new quota with value set to zero,
		// the UP function shall: - apply the FAR identified in the FAR ID
		// for Quota Action IE ..., otherwise ... stop forwarding" — at
		// once (audit C-4: an OCS answer with no granted units). Nothing
		// has been measured yet, so there is no usage to report.
		u.QuotaExhausted = v.HasTotal && v.Total == 0
	}
	if farIE := ie.Find(children, ie.TypeFARID); farIE != nil {
		// Table 7.5.2.4-1: "FAR ID for Quota Action | C | This IE may be
		// present if the Volume Quota IE ... is provisioned in the URR and
		// the UP Function indicated support of the Quota Action feature."
		if !u.HasQuota {
			return nil, fmt.Errorf("Create URR: FAR ID for Quota Action without a Volume Quota (Table 7.5.2.4-1)")
		}
		id, err := farIE.FARIDValue()
		if err != nil {
			return nil, fmt.Errorf("Create URR FAR ID for Quota Action: %w", err)
		}
		u.QuotaActionFARID = id
	}
	return u, nil
}

// Server is the UPF's PFCP server.
type Server struct {
	log        *slog.Logger
	nodeIP     netip.Addr
	recoveryTS uint32 // NTP seconds at process start, per TS 29.244 §8.2.65
	teids      *teid.Allocator
	seids      *seid.Allocator

	mu         sync.Mutex
	associated map[string]*association // by the CP function's PFCP address (addr.String())
	sessions   map[uint64]*Session     // by UP-SEID

	compiler DataplaneCompiler // nil until SetCompiler is called (Stage A Phase 4)
	// compileMu is the session-mutation lock: every operation that changes
	// a session (establishment commit, modification, deletion, URR
	// polling) and every dataplane programming call holds it, so
	// mutations never interleave and each compile reflects the newest PFCP
	// state (rule C21). s.mu still guards the maps for readers (Session,
	// All, metrics) and is taken inside compileMu, never around it.
	compileMu sync.Mutex

	// stats/statsRuleCounterID (Stage C Phase 10) back PollURRs/
	// RunURRPolling — nil until SetStatsReader is called, see that
	// method's doc comment.
	stats              StatsReader
	statsRuleCounterID RuleCounterIDFunc

	// conn is this server's own PFCP transport.Conn, set once via SetConn
	// (Stage C Phase 10) so PollURRs can originate an async Session
	// Report Request — mirrors internal/smf/gtpc.Handler.SetConn's own
	// Stage C Phase 9b reasoning (a Session Report Request has no live
	// inbound request to reply on; it needs the shared listening Conn to
	// send from).
	conn *transport.Conn

	// supportedNetworkInstances is this UPF's local set of Network
	// Instance identifiers it has an SGi interface configured for (Stage A
	// Phase 4 fix-up — see docs/compliance/phase4-xdp-ebpf-dataplane.md).
	// Empty means "no local SGi interface config at all" (e.g. dataplane
	// disabled), in which case Network Instance is not validated — PFCP
	// sessions still establish with no fast path behind them, matching
	// this project's existing attach_on_start=false behavior.
	supportedNetworkInstances map[string]struct{}
}

// RuleFailure is the error a DataplaneCompiler returns when it could not
// program one specific rule — so the PFCP response can carry the Failed
// Rule ID that Cause "Rule creation/modification Failure" requires (TS
// 29.244 Rel-15 Table 7.5.3.1-1/7.5.5.1-1). RuleType is an
// ie.RuleIDType* value.
type RuleFailure struct {
	RuleType uint8
	RuleID   uint32
	Err      error
}

func (e *RuleFailure) Error() string {
	return fmt.Sprintf("rule type %d id %d: %v", e.RuleType, e.RuleID, e.Err)
}

func (e *RuleFailure) Unwrap() error { return e.Err }

// dataplaneRejection maps a dataplane programming error to the PFCP
// rejection: Cause 73 "Rule creation/modification Failure" ("a received
// Rule failed to be stored and be applied in the UP function", Table
// 8.2.1-1) with its required Failed Rule ID when the failing rule is
// known; otherwise Cause 77 "System failure" ("a system error
// condition"), which needs no Failed Rule ID.
func dataplaneRejection(err error) (uint8, []*ie.IE) {
	var rf *RuleFailure
	if errors.As(err, &rf) {
		return ie.CauseRuleCreationFailure, []*ie.IE{ie.NewFailedRuleID(rf.RuleType, rf.RuleID)}
	}
	return ie.CauseSystemFailure, nil
}

// DataplaneCompiler is the seam between this PFCP server's authoritative
// PDR/FAR session state and whatever actually forwards packets (Stage A
// Phase 4: the XDP/eBPF dataplane in internal/dataplane/bpf). Per rule
// C21, this package owns the policy model; a DataplaneCompiler
// implementation is a derived, replaceable projection of it — this
// interface is defined here (the consumer) rather than in the bpf package
// so pfcpserver has no compile-time dependency on BPF specifics.
//
// Install/Update are called before the PFCP change is committed, under
// compileMu, and an error rejects the PFCP request (audit H-4): an
// establishment or modification the dataplane cannot apply is answered
// with Cause "Rule creation/modification Failure" (with the Failed Rule ID
// from a RuleFailure) or "System failure", and the previous state is kept.
// Remove is called after the PFCP session is gone; its error is logged.
type DataplaneCompiler interface {
	InstallSession(sess *Session) error
	UpdateSession(sess *Session) error
	RemoveSession(sess *Session) error
}

// HasLocalTEID reports whether t is a local F-TEID of a PFCP session on
// this UPF: every uplink PDR's TEID is allocated from s.teids (the PDI
// F-TEID CHOOSE path), and freed when the PDR or session is removed. The
// GTP-U endpoint uses it to decide that "no EPS Bearer context ... exists"
// for a G-PDU (TS 29.281 §7.3.1, audit C-5) from PFCP state, which is
// authoritative (rule C21). Safe for concurrent use.
func (s *Server) HasLocalTEID(t uint32) bool { return s.teids.InUse(t) }

// SetCompiler installs the dataplane compiler. Must be called before any
// PFCP session traffic arrives to take effect for that traffic; safe to
// call once at startup (not safe for concurrent use with itself).
func (s *Server) SetCompiler(c DataplaneCompiler) {
	s.mu.Lock()
	s.compiler = c
	s.mu.Unlock()
}

// dataplane returns the installed compiler (or nil) under s.mu, for
// callers about to program it outside the lock.
func (s *Server) dataplane() DataplaneCompiler {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.compiler
}

// resyncDataplaneLocked recompiles upSEID's current PFCP state into the
// dataplane. The caller must hold compileMu. A session that no longer
// exists is skipped.
func (s *Server) resyncDataplaneLocked(upSEID uint64) error {
	s.mu.Lock()
	sess, ok := s.sessions[upSEID]
	var snap *Session
	if ok {
		snap = copySession(sess)
	}
	compiler := s.compiler
	s.mu.Unlock()
	if !ok || compiler == nil {
		return nil
	}
	return compiler.UpdateSession(snap)
}

// StatsReader reads a BPF rule's packet/byte counters by counter ID —
// same shape as internal/upf/metrics.StatsReader (Stage A Phase 6),
// duplicated locally rather than imported to avoid this package importing
// the metrics package for a two-method interface. A nil StatsReader (or
// unset via SetStatsReader) means URR polling is inert — Create URR still
// stores state, but PollURRs never fires, matching this codebase's
// existing "nil dependency = feature inert, not broken" convention
// (DataplaneCompiler).
type StatsReader interface {
	ReadStats(counterID uint32) (packets, bytes uint64, ok bool)
}

// RuleCounterIDFunc returns the counter ID the dataplane compiler
// allocated for a PDR's stats entry (0 if none) — implemented by
// bpf.Compiler.CounterID.
type RuleCounterIDFunc func(upSEID uint64, pdrID uint16) uint32

// SetStatsReader installs the dataplane's byte-counter reader and counter-
// ID function (Stage C Phase 10), enabling PollURRs/RunURRPolling. Must be
// called before Start if URR-based charging is configured — see
// StatsReader's doc comment for the nil/unset behavior.
func (s *Server) SetStatsReader(reader StatsReader, ruleCounterID RuleCounterIDFunc) {
	s.mu.Lock()
	s.stats = reader
	s.statsRuleCounterID = ruleCounterID
	s.mu.Unlock()
}

// SetConn installs this server's own PFCP transport.Conn (Stage C Phase
// 10), enabling PollURRs to originate an async Session Report Request.
// Per rule C9, conn's Serve(ctx) must already be running (it is — this is
// the same Conn Handle itself is registered on) before any Send call.
func (s *Server) SetConn(conn *transport.Conn) {
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
}

// RunURRPolling runs PollURRs on a fixed interval until ctx is cancelled
// (Stage C Phase 10) — mirrors internal/smf/pfcpclient.Client.
// RunHeartbeat's ticker-loop shape.
func (s *Server) RunURRPolling(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.PollURRs(ctx)
		}
	}
}

// PollURRs is one polling pass (Stage C Phase 10) over every session's
// URRs, applying TS 29.244 Rel-15 §5.2.2.2.1/§5.2.2.3.1 (see URR's doc
// comment for the measurement arithmetic):
//   - usage since the last report reaching the Volume Threshold generates
//     a usage report (trigger VOLTH) and resets the measurement;
//   - usage since QuotaBaseline reaching the Volume Quota marks the URR
//     QuotaExhausted (the dataplane then drops its PDRs' traffic) and —
//     only when no Volume Threshold is provisioned — generates a usage
//     report (trigger VOLQU): "When both a Volume (or Time) Threshold and
//     a Volume (or Time) Quota are provisioned, the UP function shall send
//     a usage report only when reaching the Volume (or Time) Threshold;
//     when subsequently reaching the Volume (or Time) Quota, the UP
//     function shall stop forwarding packets ... without sending a new
//     usage report to the CP function."
//
// All URR state (baselines, UR-SEQN, exhaustion) changes under s.mu; the
// Session Report Requests and dataplane recompiles happen after it is
// released. Enforcement granularity is the polling interval. No-ops
// entirely if SetStatsReader/SetConn were never called.
func (s *Server) PollURRs(ctx context.Context) {
	s.compileMu.Lock()
	s.mu.Lock()
	if s.stats == nil || s.statsRuleCounterID == nil || s.conn == nil {
		s.mu.Unlock()
		s.compileMu.Unlock()
		return
	}
	conn := s.conn
	now := time.Now()
	type pending struct {
		sess   *Session
		report *ie.IE
		urrID  uint32
		total  uint64
	}
	var toReport []pending
	var recompile []uint64
	for _, sess := range s.sessions {
		exhausted := false
		for _, urr := range sess.URRs {
			ul, dl, ok := s.urrCounts(sess, urr)
			if !ok {
				continue
			}
			if ul < urr.ReportBaselineUL || dl < urr.ReportBaselineDL {
				// A counter went backwards (its PDR was removed and
				// re-created): restart the measurement rather than
				// report an unsigned underflow.
				urr.ReportBaselineUL, urr.ReportBaselineDL = ul, dl
				urr.QuotaBaseline = ul + dl
				continue
			}
			if urr.QuotaExhausted {
				// Measurement stops with forwarding (§5.2.2.2.1 NOTE 7:
				// URRs of a PDR whose traffic is dropped "need also to
				// stop their measurements"); the next report comes with
				// the next quota. Audit C-4: a zero threshold under a
				// zero quota would otherwise report on every poll.
				continue
			}
			sinceReport := (ul - urr.ReportBaselineUL) + (dl - urr.ReportBaselineDL)
			var trigger ie.UsageReportTrigger
			if urr.HasThreshold && urr.Threshold.HasTotal && sinceReport >= urr.Threshold.Total {
				trigger.VolumeThreshold = true
			}
			if urr.HasQuota && urr.Quota.HasTotal && !urr.QuotaExhausted && ul+dl >= urr.QuotaBaseline && ul+dl-urr.QuotaBaseline >= urr.Quota.Total {
				urr.QuotaExhausted = true
				exhausted = true
				if !urr.HasThreshold {
					trigger.VolumeQuota = true
				}
			}
			if !trigger.VolumeThreshold && !trigger.VolumeQuota {
				continue
			}
			report := s.takeUsageReport(urr, ul, dl, trigger, now, ie.NewUsageReport)
			toReport = append(toReport, pending{sess: sess, report: report, urrID: urr.ID, total: sinceReport})
		}
		if exhausted {
			recompile = append(recompile, sess.UPSEID)
		}
	}
	s.mu.Unlock()

	for _, upSEID := range recompile {
		s.log.Info("PFCP: Volume Quota exhausted — dataplane stops forwarding for the URR's PDRs", "up_seid", upSEID)
		if err := s.resyncDataplaneLocked(upSEID); err != nil {
			s.log.Error("PFCP: dataplane compiler failed to apply quota exhaustion", "up_seid", upSEID, "error", err)
		}
	}
	s.compileMu.Unlock()
	// Send outside s.mu — Session Report Request is a network round trip
	// (conn.Send waits for the Response).
	for _, p := range toReport {
		s.sendUsageReport(ctx, conn, p.sess, p.report, p.urrID, p.total)
	}
}

// RedirectTarget is what internal/upf/redirect needs to answer an
// uplink HTTP request on a redirect rule (audit C-4): the effective
// uplink FAR's Redirect Information and the downlink GTP-U peer.
type RedirectTarget struct {
	Redirect ie.RedirectInformation
	PeerTEID uint32
	PeerIPv4 netip.Addr
}

// RedirectTarget looks up, from PFCP state (rule C21), the redirect for
// the session whose uplink rule is on teid: the uplink PDR without an
// SDF Filter on that TEID, whose effective FAR — its own, or once its URR
// has exhausted the Volume Quota, the FAR ID for Quota Action
// (§5.2.2.2.1) — carries Redirect Information; and the Outer Header
// Creation of the session's downlink PDR (without an SDF Filter) FAR.
func (s *Server) RedirectTarget(teid uint32) (RedirectTarget, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		var ul, dl *PDR
		for _, p := range sess.PDRs {
			if p.HasSDFFilter {
				continue
			}
			switch {
			case p.SourceInterface == ie.InterfaceAccess && p.LocalTEID == teid:
				if ul == nil || p.Precedence < ul.Precedence {
					ul = p
				}
			case p.SourceInterface == ie.InterfaceCore:
				if dl == nil || p.Precedence < dl.Precedence {
					dl = p
				}
			}
		}
		if ul == nil {
			continue
		}
		far := sess.FARs[ul.FARID]
		if u := sess.URRs[ul.URRID]; ul.URRID != 0 && u != nil && u.QuotaExhausted {
			far = sess.FARs[u.QuotaActionFARID]
		}
		if far == nil || !far.HasRedirect || dl == nil {
			return RedirectTarget{}, false
		}
		dlFAR := sess.FARs[dl.FARID]
		if dlFAR == nil || !dlFAR.HasOHC || dlFAR.OHCDesc != ie.OHCDescGTPUUDPIPv4 {
			return RedirectTarget{}, false
		}
		return RedirectTarget{Redirect: far.Redirect, PeerTEID: dlFAR.OHCTEID, PeerIPv4: dlFAR.OHCIPv4}, true
	}
	return RedirectTarget{}, false
}

// reportZeroQuota sends the usage report a zero Volume Quota requires
// (audit C-4). TS 29.244 Rel-15 §5.2.2.3.1: "At receiving a new quota with
// value set to zero, the UP function shall: - apply the FAR identified in
// the FAR ID for Quota Action IE if the CP function has provisioned it,
// otherwise the UP function shall stop forwarding packets ..., and -
// report in a usage report the network resources usage measurement since
// the last usage report for that URR." The quota action itself was
// applied by the modification that set the quota. Sent in the background:
// the caller has already answered the Session Modification Request.
func (s *Server) reportZeroQuota(upSEID uint64, urrIDs []uint32) {
	s.mu.Lock()
	sess, ok := s.sessions[upSEID]
	conn := s.conn
	if !ok || conn == nil {
		s.mu.Unlock()
		return
	}
	type pending struct {
		report *ie.IE
		urrID  uint32
		total  uint64
	}
	var out []pending
	now := time.Now()
	for _, id := range urrIDs {
		urr, ok := sess.URRs[id]
		if !ok {
			continue
		}
		ul, dl, ok := s.urrCounts(sess, urr)
		if !ok || ul < urr.ReportBaselineUL || dl < urr.ReportBaselineDL {
			continue
		}
		total := (ul - urr.ReportBaselineUL) + (dl - urr.ReportBaselineDL)
		out = append(out, pending{s.takeUsageReport(urr, ul, dl, ie.UsageReportTrigger{VolumeQuota: true}, now, ie.NewUsageReport), id, total})
	}
	s.mu.Unlock()
	if len(out) == 0 {
		return
	}
	panicguard.Go(s.log, "zero-quota usage report", func() {
		for _, p := range out {
			s.sendUsageReport(context.Background(), conn, sess, p.report, p.urrID, p.total)
		}
	})
}

// takeUsageReport builds one Usage Report for urr from its current
// counters and, per §5.2.2.3.1, resets its measurement: UR-SEQN advances,
// the report baseline moves to the current counters, and the next
// measurement period starts now. newReport selects the message-specific
// Usage Report IE type (80 in a Session Report Request, 79 in a Session
// Deletion Response). Must be called with s.mu held (or on a session no
// longer reachable from s.sessions).
func (s *Server) takeUsageReport(urr *URR, ul, dl uint64, trigger ie.UsageReportTrigger, now time.Time, newReport func(...*ie.IE) *ie.IE) *ie.IE {
	upUL, upDL := ul-urr.ReportBaselineUL, dl-urr.ReportBaselineDL
	report := newReport(
		ie.NewURRID(urr.ID),
		ie.NewURSEQN(urr.NextURSEQN),
		ie.NewUsageReportTrigger(trigger),
		ie.NewStartTime(urr.LastReportAt),
		ie.NewEndTime(now),
		// §5.2.2.3.1: "For the volume-based measurement method, the UP
		// function shall include all the counters (Total, Uplink and
		// Downlink) of the URR in the Volume Measurement IE".
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: upUL + upDL, HasUL: true, UL: upUL, HasDL: true, DL: upDL}),
	)
	urr.NextURSEQN++
	urr.ReportBaselineUL, urr.ReportBaselineDL = ul, dl
	urr.LastReportAt = now
	return report
}

// sendUsageReport sends one already-built Usage Report in a PFCP Session
// Report Request. It reads only fields of sess that never change after
// establishment (CPSEID, CPPFCPReportAddr, UPSEID), so it needs no lock.
func (s *Server) sendUsageReport(ctx context.Context, conn *transport.Conn, sess *Session, report *ie.IE, urrID uint32, totalBytes uint64) {
	if sess.CPPFCPReportAddr == nil {
		s.log.Warn("PFCP: usage report due but no CP report address stored, cannot send Session Report Request",
			"up_seid", sess.UPSEID, "urr_id", urrID)
		return
	}
	seq := conn.AllocSeq()
	raw, err := message.MarshalSessionReportRequest(seq, sess.CPSEID, ie.NewReportTypeUsageReport(), []*ie.IE{report})
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Report Request", "up_seid", sess.UPSEID, "urr_id", urrID, "error", err)
		return
	}
	respRaw, err := conn.Send(ctx, sess.CPPFCPReportAddr, raw)
	if err != nil {
		s.log.Warn("PFCP: Session Report Request failed", "up_seid", sess.UPSEID, "urr_id", urrID, "to", sess.CPPFCPReportAddr, "error", err)
		return
	}
	resp, err := message.ParseSessionReportResponse(respRaw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Report Response", "up_seid", sess.UPSEID, "urr_id", urrID, "error", err)
		return
	}
	cause, _ := resp.Cause.CauseValue()
	s.log.Info("PFCP: Session Report Request (usage report) sent", "up_seid", sess.UPSEID, "urr_id", urrID, "total_bytes", totalBytes, "cause", cause)
}

// SetSupportedNetworkInstances installs the set of Network Instance
// identifiers this UPF has a local SGi interface configured for (Stage A
// Phase 4 fix-up). Safe to call at any time, including concurrently with
// in-flight PFCP traffic (guarded by s.mu, the same lock protecting
// s.sessions/s.associated) — unlike SetCompiler, which relies on the
// caller's ordering discipline (see main.go: called before Serve starts),
// this one does not assume that, because a test harness or future caller
// changing that ordering would otherwise reintroduce exactly the
// unsynchronized-map-write race this fix-up's own test suite caught. An
// empty or unset list means Network Instance is not validated at all (see
// supportsNetworkInstance).
func (s *Server) SetSupportedNetworkInstances(names []string) {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	s.mu.Lock()
	s.supportedNetworkInstances = m
	s.mu.Unlock()
}

// supportsNetworkInstance reports whether ni is acceptable: empty (FAR
// didn't specify one), no local SGi config to validate against at all
// (dataplane disabled), or explicitly configured.
func (s *Server) supportsNetworkInstance(ni string) bool {
	if ni == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.supportedNetworkInstances) == 0 {
		return true
	}
	_, ok := s.supportedNetworkInstances[ni]
	return ok
}

// New creates a PFCP server. nodeIP is this UPF's Node ID address, also
// used as the local address advertised in F-SEID/F-TEID IEs. recoveryTS is
// the NTP-format (seconds since 1900) boot timestamp per TS 29.244
// §8.2.65.
func New(nodeIP netip.Addr, recoveryTS uint32, log *slog.Logger) *Server {
	return &Server{
		log:        log,
		nodeIP:     nodeIP,
		recoveryTS: recoveryTS,
		teids:      teid.NewAllocator(),
		seids:      seid.NewAllocator(),
		associated: make(map[string]*association),
		sessions:   make(map[uint64]*Session),
	}
}

// SessionCount returns the number of active PFCP sessions (observability).
func (s *Server) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// Session returns a deep-copied snapshot of a session by UP-SEID, for
// diagnostics/tests. A snapshot, not a live pointer, is required for
// actual safety, not just test convenience: Session() releases s.mu
// before returning, so a caller reading fields off a *live* PDR/FAR
// pointer afterward would be racing any concurrent Handle() call that
// mutates that same session (e.g. a Session Modification Request
// arriving from the CP function) — this is the exact class of bug caught
// once already in handleSessionModification (see that function's
// comment) and is not fixable by holding the lock more carefully at the
// call site, since the caller is a different goroutine than the one that
// held the lock. Copying is the only correct fix here.
func (s *Server) Session(upSEID uint64) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[upSEID]
	if !ok {
		return nil, false
	}
	return copySession(sess), true
}

// All returns a deep-copied snapshot of every active session, for
// observability (Prometheus PDR/FAR/counter metrics, Stage A Phase 6).
// Same live-pointer-safety rationale as Session's doc comment.
func (s *Server) All() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, copySession(sess))
	}
	return out
}

// AssociatedPeers returns the address strings of every peer with an active
// PFCP Association, for observability (Stage A Phase 6).
func (s *Server) AssociatedPeers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.associated))
	for addr := range s.associated {
		out = append(out, addr)
	}
	return out
}

// copySession deep-copies a Session's PDR/FAR maps (and the PDR/FAR
// values themselves) so the result is safe to read without holding s.mu.
// PDR/FAR contain no fields requiring copy beyond a struct-level copy
// (netip.Addr is a value type).
func copySession(sess *Session) *Session {
	cp := &Session{UPSEID: sess.UPSEID, CPSEID: sess.CPSEID, CPAddr: sess.CPAddr, CPPFCPReportAddr: sess.CPPFCPReportAddr}
	cp.PDRs = make(map[uint16]*PDR, len(sess.PDRs))
	for id, pdr := range sess.PDRs {
		p := *pdr
		p.QERIDs = append([]uint32(nil), pdr.QERIDs...)
		cp.PDRs[id] = &p
	}
	cp.FARs = make(map[uint32]*FAR, len(sess.FARs))
	for id, far := range sess.FARs {
		f := *far
		cp.FARs[id] = &f
	}
	cp.QERs = make(map[uint32]*QER, len(sess.QERs))
	for id, qer := range sess.QERs {
		q := *qer
		cp.QERs[id] = &q
	}
	cp.URRs = make(map[uint32]*URR, len(sess.URRs))
	for id, urr := range sess.URRs {
		u := *urr
		cp.URRs[id] = &u
	}
	cp.TrafficEndpoints = make(map[uint8]*TrafficEndpoint, len(sess.TrafficEndpoints))
	for id, te := range sess.TrafficEndpoints {
		t := *te
		cp.TrafficEndpoints[id] = &t
	}
	return cp
}

// Handle dispatches an inbound PFCP request. Implements transport.Handler.
func (s *Server) Handle(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	switch hdr.MessageType {
	case message.MsgTypeHeartbeatRequest:
		s.handleHeartbeat(conn, addr, raw)
	case message.MsgTypeAssociationSetupRequest:
		s.handleAssociationSetup(conn, addr, raw)
	case message.MsgTypeSessionEstablishmentRequest:
		s.handleSessionEstablishment(conn, addr, raw)
	case message.MsgTypeSessionModificationRequest:
		s.handleSessionModification(conn, addr, hdr, raw)
	case message.MsgTypeSessionDeletionRequest:
		s.handleSessionDeletion(conn, addr, hdr, raw)
	default:
		s.log.Warn("PFCP: unhandled message type", "from", addr, "msg_type", hdr.MessageType)
	}
}

func (s *Server) handleHeartbeat(conn *transport.Conn, addr *net.UDPAddr, raw []byte) {
	req, err := message.ParseHeartbeatRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Heartbeat Request", "from", addr, "error", err)
		return
	}
	// TS 29.244 Rel-15 §6.2.2.2: "A CP function or UP function shall be
	// prepared to receive an Heartbeat Request at any time (even from
	// unknown peers) and it shall reply with an Heartbeat Response." The
	// reply goes first, whatever the Recovery Time Stamp says.
	resp, err := message.MarshalHeartbeatResponse(req, s.recoveryTS)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Heartbeat Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Heartbeat Response", "to", addr, "error", err)
	}
	if ts, err := req.RecoveryTimeStamp.RecoveryTimeStampValue(); err == nil {
		s.observeRecoveryTS(addr.String(), ts)
	}
}

// association is one PFCP Association with a CP function. TS 29.244
// Rel-15 §6.2.6.2.2: the UP function "shall store the Node ID of the CP
// function as the identifier of the PFCP association". Sessions belong to
// the association through Session.CPPFCPReportAddr (the same address key,
// audit H-9).
type association struct {
	nodeID string // Node ID IE, as a string
	addr   *net.UDPAddr
	// recoveryTS is the CP function's remote Recovery Time Stamp (TS
	// 23.007 §19A: kept "in volatile memory" for each peer), first from
	// the Association Setup Request, then from Heartbeat Request/Response.
	recoveryTS uint32
	// unreachableSince is when this UP function's Heartbeat Requests to the
	// CP function started going unanswered; zero while it answers.
	unreachableSince time.Time
}

func (s *Server) handleAssociationSetup(conn *transport.Conn, addr *net.UDPAddr, raw []byte) {
	req, err := message.ParseAssociationSetupRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Association Setup Request", "from", addr, "error", err)
		return
	}
	nodeID := nodeIDString(req.NodeID)
	ts, _ := req.RecoveryTimeStamp.RecoveryTimeStampValue()
	// Audit H-1. TS 29.244 Rel-15 Table 7.4.4.1-1 NOTE (and TS 23.007
	// §19A): "A PFCP function that receives a PFCP Association Setup
	// Request shall proceed with - establishing the PFCP association and
	// - deleting the existing PFCP association and associated PFCP
	// sessions, if a PFCP association was already established for the
	// Node ID received in the request, regardless of the Recovery
	// Timestamp received in the request." An association from the same
	// address under another Node ID is replaced the same way: the address
	// owns the sessions.
	s.mu.Lock()
	var stale []string
	for key, a := range s.associated {
		if a.nodeID == nodeID || key == addr.String() {
			stale = append(stale, key)
		}
	}
	s.mu.Unlock()
	for _, key := range stale {
		if n := s.dropAssociation(key); n > 0 {
			s.log.Warn("PFCP: Association Setup for an existing association — its sessions deleted", "from", addr, "node_id", nodeID, "sessions", n)
		}
	}
	s.mu.Lock()
	s.associated[addr.String()] = &association{nodeID: nodeID, addr: addr, recoveryTS: ts}
	s.mu.Unlock()

	resp, err := message.MarshalAssociationSetupResponse(
		req, ie.CauseRequestAccepted, ie.NewNodeIDIPv4(s.nodeIP), s.recoveryTS,
		// Audit C-4 adds TREU (Redirect Information in a FAR), PDIU
		// (Traffic Endpoints) and QUOAC (FAR ID for Quota Action).
		ie.NewUPFunctionFeatures(ie.UPFunctionFeaturesFTUP|ie.UPFunctionFeaturesHEEU|
			ie.UPFunctionFeaturesTREU|ie.UPFunctionFeaturesPDIU|ie.UPFunctionFeaturesQUOAC),
	)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Association Setup Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Association Setup Response", "to", addr, "error", err)
		return
	}
	s.log.Info("PFCP: association established", "peer", addr, "node_id", nodeID)
}

// nodeIDString renders a Node ID IE as the association identifier: the
// IPv4 address when it is one, otherwise the raw value (FQDN or IPv6).
func nodeIDString(n *ie.IE) string {
	if a, err := n.NodeIDIPv4Value(); err == nil {
		return a.String()
	}
	return fmt.Sprintf("%x", n.Value)
}

// observeRecoveryTS applies TS 23.007 Rel-15 §19A to a Recovery Time
// Stamp received from the CP function at key in a Heartbeat Request or
// Response:
//   - "If no previous value was stored, the Recovery Time Stamp value
//     received ... shall be stored";
//   - "If the value ... previously stored ... is smaller than the Recovery
//     Time Stamp value received ..., this indicates that the entity that
//     sent the Heartbeat Request or Response messages has restarted" —
//     and §17.1A.3: "When a PGW-U detects that a peer PFCP entity in the
//     PGW-C has restarted, the PGW-U shall delete all session contexts
//     affected by the restart". The association goes with them: the
//     restarted CP function has lost it and must set up a new one;
//   - "If the value ... previously stored ... is larger ..., this
//     indicates a possible race condition ... The received ... new
//     Recovery Time Stamp value shall be discarded and an error may be
//     logged."
//
// A peer with no association has nothing to compare against or delete.
func (s *Server) observeRecoveryTS(key string, ts uint32) {
	s.mu.Lock()
	a, ok := s.associated[key]
	var prev uint32
	if ok {
		prev = a.recoveryTS
		if prev == 0 {
			a.recoveryTS = ts
		}
	}
	s.mu.Unlock()
	switch {
	case !ok || prev == 0 || ts == prev:
	case ts > prev:
		n := s.dropAssociation(key)
		s.log.Warn("PFCP: CP function restarted (newer Recovery Time Stamp) — its sessions and association deleted", "peer", key, "previous", prev, "received", ts, "sessions", n)
	default:
		s.log.Error("PFCP: older Recovery Time Stamp from CP function discarded", "peer", key, "stored", prev, "received", ts)
	}
}

// dropAssociation removes the association at key and deletes every PFCP
// session it owns, returning how many. Each session is torn down as a
// Session Deletion would tear it down (TEIDs, SEID, dataplane), except
// that no usage is reported: the CP function that would receive it has
// restarted or is unreachable.
func (s *Server) dropAssociation(key string) int {
	s.compileMu.Lock()
	defer s.compileMu.Unlock()
	s.mu.Lock()
	delete(s.associated, key)
	var gone []*Session
	for seid, sess := range s.sessions {
		if sess.CPPFCPReportAddr != nil && sess.CPPFCPReportAddr.String() == key {
			delete(s.sessions, seid)
			gone = append(gone, sess)
		}
	}
	compiler := s.compiler
	s.mu.Unlock()
	for _, sess := range gone {
		s.releaseSessionResources(compiler, sess)
	}
	return len(gone)
}

// releaseSessionResources frees what a PFCP session removed from
// s.sessions still holds: its local F-TEIDs, its UP SEID and its
// dataplane state. The caller holds compileMu and has already removed
// sess from s.sessions, so nothing else can reach it.
func (s *Server) releaseSessionResources(compiler DataplaneCompiler, sess *Session) {
	for _, pdr := range sess.PDRs {
		if !pdr.HasTrafficEndpoint {
			s.teids.Free(pdr.LocalTEID)
		}
	}
	for _, te := range sess.TrafficEndpoints {
		s.teids.Free(te.LocalTEID)
	}
	s.seids.Free(sess.UPSEID)
	if compiler != nil {
		if err := compiler.RemoveSession(sess); err != nil {
			s.log.Error("PFCP: dataplane compiler failed to remove session", "up_seid", sess.UPSEID, "error", err)
		}
	}
}

// RunHeartbeat probes every associated CP function with a Heartbeat
// Request each interval until ctx is cancelled (audit H-1). TS 29.244
// Rel-15 §6.2.2.2: "The CP function or the UP function may send an
// Heartbeat Request on a path to the peer node to find out if it is
// alive." The Response's Recovery Time Stamp is checked as for a received
// Heartbeat Request (observeRecoveryTS). A CP function that has not
// answered for unreachableAfter loses its sessions and its association —
// TS 23.007 Rel-15 §17.1A.3: "When a PGW-U detects that a peer PFCP
// entity in the PGW-C is not reachable for a preconfigured time, the
// PGW-U shall delete all session contexts affected by the unreachability
// of the peer PFCP entity in the PGW-C that it may have stored" (and
// §20.2.9.2: "If the path to the PGW-C is down, the PGW-U should handle
// this as PGW-C Failure without Restart"). SetConn must have been called.
func (s *Server) RunHeartbeat(ctx context.Context, interval, unreachableAfter time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.HeartbeatPeers(ctx, unreachableAfter)
		}
	}
}

// HeartbeatPeers runs one round of RunHeartbeat: one Heartbeat Request to
// each associated CP function, in parallel (each Send may take T1 × N1).
func (s *Server) HeartbeatPeers(ctx context.Context, unreachableAfter time.Duration) {
	s.mu.Lock()
	conn := s.conn
	peers := make(map[string]*net.UDPAddr, len(s.associated))
	for key, a := range s.associated {
		peers[key] = a.addr
	}
	s.mu.Unlock()
	if conn == nil {
		return
	}
	var wg sync.WaitGroup
	for key, addr := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Recover(s.log, "PFCP heartbeat", "peer", key)
			s.heartbeatPeer(ctx, conn, key, addr, unreachableAfter)
		}()
	}
	wg.Wait()
}

func (s *Server) heartbeatPeer(ctx context.Context, conn *transport.Conn, key string, addr *net.UDPAddr, unreachableAfter time.Duration) {
	raw, err := message.MarshalHeartbeatRequest(conn.AllocSeq(), s.recoveryTS)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Heartbeat Request", "error", err)
		return
	}
	// The outage started, at the latest, when the unanswered request was
	// sent — not when the transport gave up on it T1 × N1 later.
	sent := time.Now()
	respRaw, sendErr := conn.Send(ctx, addr, raw)
	var resp *message.HeartbeatResponse
	if sendErr == nil {
		resp, sendErr = message.ParseHeartbeatResponse(respRaw)
	}
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	s.mu.Lock()
	a, ok := s.associated[key]
	if !ok {
		s.mu.Unlock()
		return
	}
	if sendErr == nil {
		a.unreachableSince = time.Time{}
		s.mu.Unlock()
		if ts, err := resp.RecoveryTimeStamp.RecoveryTimeStampValue(); err == nil {
			s.observeRecoveryTS(key, ts)
		}
		return
	}
	if a.unreachableSince.IsZero() {
		a.unreachableSince = sent
	}
	down := now.Sub(a.unreachableSince)
	s.mu.Unlock()
	if down < unreachableAfter {
		s.log.Warn("PFCP: Heartbeat to CP function unanswered", "peer", key, "unreachable_for", down.Round(time.Second), "error", sendErr)
		return
	}
	n := s.dropAssociation(key)
	s.log.Error("PFCP: CP function unreachable — its sessions and association deleted", "peer", key, "unreachable_for", down.Round(time.Second), "sessions", n)
}

func (s *Server) isAssociated(addr *net.UDPAddr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.associated[addr.String()]
	return ok
}

// ownedBy reports whether sess was established by the CP function at addr
// — the same UDP address key the association map uses. Another associated
// CP function must not be able to modify or delete it (audit H-9). Must be
// called with s.mu held.
func (sess *Session) ownedBy(addr *net.UDPAddr) bool {
	return sess.CPPFCPReportAddr != nil && sess.CPPFCPReportAddr.String() == addr.String()
}

// rejectUnassociated answers a Session Modification/Deletion Request from
// a peer with no PFCP Association — TS 29.244 Rel-15 §5.8.3: "When an PFCP
// Association is not yet established with a CP function, the UP function:
// - shall reject any incoming PFCP Session related messages from that CP
// function, with a cause indicating that no PFCP association exists with
// the peer entity." (Cause 72, Table 8.2.1-1: "No established PFCP
// Association".) Header SEID 0: no CP SEID is known for this peer.
// Returns true if the request was rejected.
func (s *Server) rejectUnassociated(conn *transport.Conn, addr *net.UDPAddr, seq uint32, marshal func(seq uint32, seid uint64, cause uint8, extra ...*ie.IE) ([]byte, error)) bool {
	if s.isAssociated(addr) {
		return false
	}
	s.log.Warn("PFCP: session-related request from a peer with no PFCP Association — rejected", "from", addr)
	if resp, err := marshal(seq, 0, ie.CauseNoEstablishedAssociation); err == nil {
		_ = conn.Reply(addr, resp)
	}
	return true
}

func (s *Server) handleSessionEstablishment(conn *transport.Conn, addr *net.UDPAddr, raw []byte) {
	req, err := message.ParseSessionEstablishmentRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Establishment Request", "from", addr, "error", err)
		return
	}

	if !s.isAssociated(addr) {
		s.log.Warn("PFCP: Session Establishment rejected — no established association", "from", addr)
		s.replyEstablishmentReject(conn, addr, req, ie.CauseNoEstablishedAssociation)
		return
	}

	cpFSEID, err := req.CPFSEID.FSEIDValue()
	if err != nil {
		s.log.Warn("PFCP: Session Establishment Request has malformed CP F-SEID", "from", addr, "error", err)
		s.replyEstablishmentReject(conn, addr, req, ie.CauseMandatoryIEIncorrect)
		return
	}

	sess := &Session{
		CPSEID: cpFSEID.SEID, CPAddr: cpFSEID.IPv4, CPPFCPReportAddr: addr,
		PDRs: make(map[uint16]*PDR), FARs: make(map[uint32]*FAR), QERs: make(map[uint32]*QER), URRs: make(map[uint32]*URR),
		TrafficEndpoints: make(map[uint8]*TrafficEndpoint),
	}

	var createdPDRs []*ie.IE
	var allocatedTEIDs []uint32
	fail := func(cause uint8, extra ...*ie.IE) {
		for _, t := range allocatedTEIDs {
			s.teids.Free(t)
		}
		s.replyEstablishmentReject(conn, addr, req, cause, extra...)
	}

	// Audit C-4: Traffic Endpoints before the PDRs that refer to them.
	for _, cte := range req.CreateTrafficEndpoints {
		te, createdIE, err := s.buildTrafficEndpoint(cte)
		if err != nil {
			s.log.Warn("PFCP: Session Establishment rejected — bad Create Traffic Endpoint", "from", addr, "error", err)
			fail(ie.CauseMandatoryIEIncorrect)
			return
		}
		if te.LocalTEID != 0 {
			allocatedTEIDs = append(allocatedTEIDs, te.LocalTEID)
		}
		if _, dup := sess.TrafficEndpoints[te.ID]; dup {
			s.log.Warn("PFCP: Session Establishment rejected — duplicate Traffic Endpoint ID", "from", addr, "te_id", te.ID)
			fail(ie.CauseMandatoryIEIncorrect)
			return
		}
		sess.TrafficEndpoints[te.ID] = te
		if createdIE != nil {
			createdPDRs = append(createdPDRs, createdIE)
		}
	}

	for _, cpdr := range req.CreatePDRs {
		pdr, teidAllocated, createdIE, err := s.buildPDRFromCreatePDR(cpdr, sess.TrafficEndpoints)
		if err != nil {
			s.log.Warn("PFCP: Session Establishment rejected — bad Create PDR", "from", addr, "error", err)
			fail(ie.CauseMandatoryIEIncorrect)
			return
		}
		if teidAllocated {
			allocatedTEIDs = append(allocatedTEIDs, pdr.LocalTEID)
		}
		sess.PDRs[pdr.ID] = pdr
		if createdIE != nil {
			createdPDRs = append(createdPDRs, createdIE)
		}
	}

	for _, cqer := range req.CreateQERs {
		qer, err := buildQERFromCreateQER(cqer)
		if err != nil {
			s.log.Warn("PFCP: Session Establishment rejected — bad Create QER", "from", addr, "error", err)
			fail(ie.CauseMandatoryIEIncorrect)
			return
		}
		sess.QERs[qer.ID] = qer
	}

	for _, curr := range req.CreateURRs {
		urr, err := buildURRFromCreateURR(curr)
		if err != nil {
			s.log.Warn("PFCP: Session Establishment rejected — bad Create URR", "from", addr, "error", err)
			fail(ie.CauseMandatoryIEIncorrect)
			return
		}
		sess.URRs[urr.ID] = urr
	}

	for _, cfar := range req.CreateFARs {
		far, err := buildFARFromCreateFAR(cfar)
		if err != nil {
			s.log.Warn("PFCP: Session Establishment rejected — bad Create FAR", "from", addr, "error", err)
			fail(ie.CauseMandatoryIEIncorrect)
			return
		}
		if !s.supportsNetworkInstance(far.NetworkInstance) {
			// This FAR names a Network Instance (APN) this UPF has no
			// local SGi interface configured for — reject rather than
			// silently install a FAR whose traffic could never egress
			// correctly. Cause 73 (Rule creation/modification Failure,
			// TS 29.244 Rel-15 Table 8.2.1-1) fits: the rule as specified
			// cannot be created, not a malformed-IE case (Network
			// Instance is O and well-formed here).
			s.log.Warn("PFCP: Session Establishment rejected — unsupported Network Instance",
				"from", addr, "far_id", far.ID, "network_instance", far.NetworkInstance)
			// Table 7.5.3.1-1: Failed Rule ID C, "shall be included if the
			// Cause IE indicates a rejection due to a rule creation or
			// modification failure".
			fail(ie.CauseRuleCreationFailure, ie.NewFailedRuleID(ie.RuleIDTypeFAR, far.ID))
			return
		}
		sess.FARs[far.ID] = far
	}
	if err := validateQuotaActionFARs(sess); err != nil {
		s.log.Warn("PFCP: Session Establishment rejected", "from", addr, "error", err)
		fail(ie.CauseMandatoryIEIncorrect)
		return
	}

	upSEID, err := s.seids.Alloc()
	if err != nil {
		s.log.Error("PFCP: SEID allocation failed", "from", addr, "error", err)
		fail(ie.CauseSystemFailure)
		return
	}
	sess.UPSEID = upSEID

	// Audit H-4: install into the dataplane before the session becomes
	// visible, and reject the establishment if that fails — never report
	// "Request accepted" for a session with no forwarding behind it.
	// sess is not yet in s.sessions, so it can be read without s.mu.
	s.compileMu.Lock()
	if compiler := s.dataplane(); compiler != nil {
		if err := compiler.InstallSession(copySession(sess)); err != nil {
			if rerr := compiler.RemoveSession(sess); rerr != nil {
				s.log.Error("PFCP: dataplane cleanup after a failed install also failed", "up_seid", upSEID, "error", rerr)
			}
			s.compileMu.Unlock()
			s.seids.Free(upSEID)
			cause, extra := dataplaneRejection(err)
			s.log.Error("PFCP: Session Establishment rejected — dataplane could not install the rules", "from", addr, "up_seid", upSEID, "cause", cause, "error", err)
			fail(cause, extra...)
			return
		}
	}
	s.mu.Lock()
	s.sessions[upSEID] = sess
	s.mu.Unlock()
	s.compileMu.Unlock()
	resp, err := message.MarshalSessionEstablishmentResponse(
		req.SequenceNumber, cpFSEID.SEID, ie.CauseRequestAccepted,
		ie.NewNodeIDIPv4(s.nodeIP), ie.NewFSEID(upSEID, s.nodeIP), createdPDRs,
	)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Establishment Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Session Establishment Response", "to", addr, "error", err)
		return
	}
	s.log.Info("PFCP: session established", "from", addr, "cp_seid", cpFSEID.SEID, "up_seid", upSEID,
		"pdrs", len(sess.PDRs), "fars", len(sess.FARs))
}

func (s *Server) replyEstablishmentReject(conn *transport.Conn, addr *net.UDPAddr, req *message.SessionEstablishmentRequest, cause uint8, extra ...*ie.IE) {
	resp, err := message.MarshalSessionEstablishmentResponse(req.SequenceNumber, 0, cause, ie.NewNodeIDIPv4(s.nodeIP), nil, nil, extra...)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Establishment reject", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Session Establishment reject", "to", addr, "error", err)
	}
}

// buildPDRFromCreatePDR decodes one Create PDR grouped IE per TS 29.244
// Rel-15 Table 7.5.2.2-1/7.5.2.2-2. Returns the stored PDR, whether a TEID
// was allocated (so the caller can roll it back on later failure), and the
// Created PDR response IE (nil if the PDI didn't request CHOOSE).
func (s *Server) buildPDRFromCreatePDR(cpdr *ie.IE, tes map[uint8]*TrafficEndpoint) (*PDR, bool, *ie.IE, error) {
	children, err := cpdr.Children()
	if err != nil {
		return nil, false, nil, fmt.Errorf("Create PDR: %w", err)
	}
	pdrIDIE := ie.Find(children, ie.TypePDRID)
	precIE := ie.Find(children, ie.TypePrecedence)
	pdiIE := ie.Find(children, ie.TypePDI)
	if pdrIDIE == nil || precIE == nil || pdiIE == nil {
		return nil, false, nil, fmt.Errorf("Create PDR missing mandatory PDR ID/Precedence/PDI (Table 7.5.2.2-1)")
	}
	pdrID, err := pdrIDIE.PDRIDValue()
	if err != nil {
		return nil, false, nil, err
	}
	prec, err := precIE.PrecedenceValue()
	if err != nil {
		return nil, false, nil, err
	}
	pdiChildren, err := pdiIE.Children()
	if err != nil {
		return nil, false, nil, fmt.Errorf("PDI: %w", err)
	}
	srcIfaceIE := ie.Find(pdiChildren, ie.TypeSourceInterface)
	if srcIfaceIE == nil {
		return nil, false, nil, fmt.Errorf("PDI missing mandatory Source Interface (Table 7.5.2.2-2)")
	}
	srcIface, err := srcIfaceIE.SourceInterfaceValue()
	if err != nil {
		return nil, false, nil, err
	}

	pdr := &PDR{ID: pdrID, Precedence: prec, SourceInterface: srcIface}
	if farIDIE := ie.Find(children, ie.TypeFARID); farIDIE != nil {
		farID, err := farIDIE.FARIDValue()
		if err != nil {
			return nil, false, nil, err
		}
		pdr.FARID = farID
	}
	if ie.Find(children, ie.TypeOuterHeaderRemoval) != nil {
		pdr.OuterHeaderRemoval = true
	}
	for _, qerIDIE := range ie.FindAll(children, ie.TypeQERID) {
		qerID, err := qerIDIE.QERIDValue()
		if err != nil {
			return nil, false, nil, err
		}
		pdr.QERIDs = append(pdr.QERIDs, qerID)
	}
	if urrIDIE := ie.Find(children, ie.TypeURRID); urrIDIE != nil {
		urrID, err := urrIDIE.URRIDValue()
		if err != nil {
			return nil, false, nil, err
		}
		pdr.URRID = urrID
	}

	var teidAllocated bool
	var createdIE *ie.IE
	if teIE := ie.Find(pdiChildren, ie.TypeTrafficEndpointID); teIE != nil {
		// Table 7.5.2.2-2: Local F-TEID and UE IP address "shall not be
		// present if Traffic Endpoint ID is present"; the PDR uses the
		// Traffic Endpoint's (§5.2.1A.2, audit C-4).
		if ie.Find(pdiChildren, ie.TypeFTEID) != nil || ie.Find(pdiChildren, ie.TypeUEIPAddress) != nil {
			return nil, false, nil, fmt.Errorf("PDI with a Traffic Endpoint ID must not carry Local F-TEID or UE IP address (Table 7.5.2.2-2)")
		}
		id, err := teIE.TrafficEndpointIDValue()
		if err != nil {
			return nil, false, nil, fmt.Errorf("PDI Traffic Endpoint ID: %w", err)
		}
		te, ok := tes[id]
		if !ok {
			return nil, false, nil, fmt.Errorf("PDI references unknown Traffic Endpoint ID %d", id)
		}
		pdr.HasTrafficEndpoint, pdr.TrafficEndpointID = true, id
		pdr.LocalTEID, pdr.UEIP, pdr.UEIPv6 = te.LocalTEID, te.UEIP, te.UEIPv6
	}
	if fteidIE := ie.Find(pdiChildren, ie.TypeFTEID); fteidIE != nil {
		_, isChoose, err := fteidIE.FTEIDPFCPValue()
		if err != nil {
			return nil, false, nil, fmt.Errorf("PDI F-TEID: %w", err)
		}
		if isChoose {
			t, err := s.teids.Alloc()
			if err != nil {
				return nil, false, nil, fmt.Errorf("uplink TEID allocation: %w", err)
			}
			pdr.LocalTEID = t
			teidAllocated = true
			createdIE = ie.NewCreatedPDR(ie.NewPDRID(pdrID), ie.NewFTEIDv4(t, s.nodeIP))
		}
	}
	if ueIPIE := ie.Find(pdiChildren, ie.TypeUEIPAddress); ueIPIE != nil {
		addr, err := ueIPIE.UEIPAddressValue()
		if err != nil {
			return nil, teidAllocated, nil, fmt.Errorf("PDI UE IP Address: %w", err)
		}
		pdr.UEIP = addr.IPv4
		pdr.UEIPv6 = addr.IPv6
	}
	if sdfIE := ie.Find(pdiChildren, ie.TypeSDFFilter); sdfIE != nil {
		filter, err := sdfIE.SDFFilterValue()
		if err != nil {
			return nil, teidAllocated, nil, fmt.Errorf("PDI SDF Filter: %w", err)
		}
		pdr.HasSDFFilter = true
		pdr.SDFFilter = filter
	}
	if qfiIE := ie.Find(pdiChildren, ie.TypeQFI); qfiIE != nil {
		qfi, err := qfiIE.QFIValue()
		if err != nil {
			return nil, teidAllocated, nil, fmt.Errorf("PDI QFI: %w", err)
		}
		pdr.HasQFI = true
		pdr.QFI = qfi
	}

	return pdr, teidAllocated, createdIE, nil
}

// buildFARFromCreateFAR decodes one Create FAR grouped IE per TS 29.244
// Rel-15 Table 7.5.2.3-1/7.5.2.3-2.
func buildFARFromCreateFAR(cfar *ie.IE) (*FAR, error) {
	children, err := cfar.Children()
	if err != nil {
		return nil, fmt.Errorf("Create FAR: %w", err)
	}
	farIDIE := ie.Find(children, ie.TypeFARID)
	actionIE := ie.Find(children, ie.TypeApplyAction)
	if farIDIE == nil || actionIE == nil {
		return nil, fmt.Errorf("Create FAR missing mandatory FAR ID/Apply Action (Table 7.5.2.3-1)")
	}
	farID, err := farIDIE.FARIDValue()
	if err != nil {
		return nil, err
	}
	action, err := actionIE.ApplyActionValue()
	if err != nil {
		return nil, err
	}
	far := &FAR{ID: farID, ApplyAction: action}
	if fpIE := ie.Find(children, ie.TypeForwardingParameters); fpIE != nil {
		fpChildren, err := fpIE.Children()
		if err != nil {
			return nil, fmt.Errorf("Forwarding Parameters: %w", err)
		}
		if diIE := ie.Find(fpChildren, ie.TypeDestinationInterface); diIE != nil {
			di, err := diIE.DestinationInterfaceValue()
			if err != nil {
				return nil, err
			}
			far.DestInterface = di
		}
		if ohcIE := ie.Find(fpChildren, ie.TypeOuterHeaderCreation); ohcIE != nil {
			ohc, err := ohcIE.OuterHeaderCreationValue()
			if err != nil {
				return nil, fmt.Errorf("Outer Header Creation: %w", err)
			}
			far.HasOHC = true
			far.OHCDesc = ohc.Description
			far.OHCTEID = ohc.TEID
			far.OHCIPv4 = ohc.IPv4
		}
		if niIE := ie.Find(fpChildren, ie.TypeNetworkInstance); niIE != nil {
			ni, err := niIE.NetworkInstanceValue()
			if err != nil {
				return nil, fmt.Errorf("Network Instance: %w", err)
			}
			far.NetworkInstance = ni
		}
		if tlmIE := ie.Find(fpChildren, ie.TypeTransportLevelMarking); tlmIE != nil {
			dscp, err := tlmIE.TransportLevelMarkingValue()
			if err != nil {
				return nil, fmt.Errorf("Transport Level Marking: %w", err)
			}
			far.HasTransportLevelMarking = true
			far.DSCP = dscp
		}
		if heIE := ie.Find(fpChildren, ie.TypeHeaderEnrichment); heIE != nil {
			he, err := heIE.HeaderEnrichmentValue()
			if err != nil {
				return nil, fmt.Errorf("Header Enrichment: %w", err)
			}
			far.HasHeaderEnrichment = true
			far.HeaderEnrichment = he
		}
		if riIE := ie.Find(fpChildren, ie.TypeRedirectInformation); riIE != nil {
			ri, err := riIE.RedirectInformationValue()
			if err != nil {
				return nil, fmt.Errorf("Redirect Information: %w", err)
			}
			far.HasRedirect, far.Redirect = true, ri
		}
	}
	return far, nil
}

// buildQERFromCreateQER decodes one Create QER grouped IE per TS 29.244
// Rel-15 Table 7.5.2.5-1 (Stage B Phase 7). M: QER ID, Gate Status
// ("This IE shall indicate whether the packets are allowed to be
// forwarded... in the uplink and/or downlink directions"). C: MBR
// ("shall be present if an MBR enforcement action shall be applied").
// GBR (C, Stage B Phase 8): "shall be present if a GBR has been
// authorized for the QER" — set for a dedicated GBR-class bearer's QER.
func buildQERFromCreateQER(cqer *ie.IE) (*QER, error) {
	children, err := cqer.Children()
	if err != nil {
		return nil, fmt.Errorf("Create QER: %w", err)
	}
	qerIDIE := ie.Find(children, ie.TypeQERID)
	gateIE := ie.Find(children, ie.TypeGateStatus)
	if qerIDIE == nil || gateIE == nil {
		return nil, fmt.Errorf("Create QER missing mandatory QER ID/Gate Status (Table 7.5.2.5-1)")
	}
	qerID, err := qerIDIE.QERIDValue()
	if err != nil {
		return nil, err
	}
	gate, err := gateIE.GateStatusValue()
	if err != nil {
		return nil, err
	}
	qer := &QER{ID: qerID, Gate: gate}
	if mbrIE := ie.Find(children, ie.TypeMBR); mbrIE != nil {
		mbr, err := mbrIE.MBRValue()
		if err != nil {
			return nil, fmt.Errorf("MBR: %w", err)
		}
		qer.HasMBR = true
		qer.MBR = mbr
	}
	if gbrIE := ie.Find(children, ie.TypeGBR); gbrIE != nil {
		gbr, err := gbrIE.GBRValue()
		if err != nil {
			return nil, fmt.Errorf("GBR: %w", err)
		}
		qer.HasGBR = true
		qer.GBR = gbr
	}
	if qfiIE := ie.Find(children, ie.TypeQFI); qfiIE != nil {
		qfi, err := qfiIE.QFIValue()
		if err != nil {
			return nil, fmt.Errorf("QFI: %w", err)
		}
		qer.HasQFI = true
		qer.QFI = qfi
	}
	return qer, nil
}

// applyUpdateQER decodes and applies one Update QER grouped IE per TS
// 29.244 Rel-15 Table 7.5.4.5-1 (Stage C Phase 9b — RAR-driven
// default-bearer QoS re-provisioning). M: QER ID. C: Gate Status, MBR,
// GBR — "The IEs which do not need to be modified shall not be included
// in the Update QER IE. The UP function shall continue to behave
// according to the values previously received for IEs not present" (NOTE
// 1, same table) — only present fields overwrite the existing QER, same
// discipline as applyUpdateFAR above.
func applyUpdateQER(sess *Session, uqer *ie.IE) error {
	children, err := uqer.Children()
	if err != nil {
		return fmt.Errorf("Update QER: %w", err)
	}
	qerIDIE := ie.Find(children, ie.TypeQERID)
	if qerIDIE == nil {
		return fmt.Errorf("Update QER missing mandatory QER ID (Table 7.5.4.5-1)")
	}
	qerID, err := qerIDIE.QERIDValue()
	if err != nil {
		return err
	}
	qer, ok := sess.QERs[qerID]
	if !ok {
		return fmt.Errorf("Update QER references unknown QER ID %d", qerID)
	}
	if gateIE := ie.Find(children, ie.TypeGateStatus); gateIE != nil {
		gate, err := gateIE.GateStatusValue()
		if err != nil {
			return fmt.Errorf("Gate Status: %w", err)
		}
		qer.Gate = gate
	}
	if mbrIE := ie.Find(children, ie.TypeMBR); mbrIE != nil {
		mbr, err := mbrIE.MBRValue()
		if err != nil {
			return fmt.Errorf("MBR: %w", err)
		}
		qer.HasMBR = true
		qer.MBR = mbr
	}
	if gbrIE := ie.Find(children, ie.TypeGBR); gbrIE != nil {
		gbr, err := gbrIE.GBRValue()
		if err != nil {
			return fmt.Errorf("GBR: %w", err)
		}
		qer.HasGBR = true
		qer.GBR = gbr
	}
	if qfiIE := ie.Find(children, ie.TypeQFI); qfiIE != nil {
		qfi, err := qfiIE.QFIValue()
		if err != nil {
			return fmt.Errorf("QFI: %w", err)
		}
		qer.HasQFI = true
		qer.QFI = qfi
	}
	return nil
}

// urrCounts returns urr's cumulative uplink and downlink byte counters:
// the sum of the BPF counters of every PDR associated with urr, split by
// the PDR's Source Interface (Access = uplink, Core = downlink). Volume
// Measurement is an aggregate over the URR's whole traffic, not per-PDR.
// ok is false if no StatsReader is installed (no dataplane). Must be
// called with s.mu held, or on a session no longer in s.sessions.
func (s *Server) urrCounts(sess *Session, urr *URR) (ul, dl uint64, ok bool) {
	if s.stats == nil || s.statsRuleCounterID == nil {
		return 0, 0, false
	}
	ul, dl = urr.RetiredUL, urr.RetiredDL
	for _, pdr := range sess.PDRs {
		if pdr.URRID != urr.ID {
			continue
		}
		_, n, found := s.stats.ReadStats(s.statsRuleCounterID(sess.UPSEID, pdr.ID))
		if !found {
			continue
		}
		if pdr.SourceInterface == ie.InterfaceCore {
			dl += n
		} else {
			ul += n
		}
	}
	return ul, dl, true
}

// retirePDRCounter folds a PDR's current counter value into its URR's
// RetiredUL/DL before the PDR is removed from sess (see URR.RetiredUL).
// sess is the modification's working copy, so a rejected request leaves
// the stored URR unchanged. The counter is read before the dataplane
// recompile deletes it; traffic counted between this read and that
// deletion (the duration of one modification) is not measured.
func (s *Server) retirePDRCounter(sess *Session, pdr *PDR) {
	if pdr.URRID == 0 || s.stats == nil || s.statsRuleCounterID == nil {
		return
	}
	urr, ok := sess.URRs[pdr.URRID]
	if !ok {
		return
	}
	_, n, found := s.stats.ReadStats(s.statsRuleCounterID(sess.UPSEID, pdr.ID))
	if !found {
		return
	}
	if pdr.SourceInterface == ie.InterfaceCore {
		urr.RetiredDL += n
	} else {
		urr.RetiredUL += n
	}
}

// applyUpdateURR applies one Update URR grouped IE (TS 29.244 Rel-15 Table
// 7.5.4.4) to sess's stored URR state. M: URR ID. Volume Threshold and
// Volume Quota are each optional — "The IEs which do not need to be
// modified shall not be included" — and each takes effect against usage
// since the last usage report (§5.2.2.3.1 NOTE 1, see URR's doc comment):
//   - a new Volume Threshold simply replaces the old one (it is always
//     measured from the report baseline);
//   - a new Volume Quota is measured from the report baseline too
//     (QuotaBaseline = ReportBaselineUL+DL), and QuotaExhausted is
//     re-evaluated against it — so the CP function's new grant re-opens
//     the dataplane unless traffic forwarded since the last report
//     already consumed it. "At receiving a new quota with value set to
//     zero, the UP function shall ... stop forwarding packets": a zero
//     quota is therefore exhausted immediately.
//
// currentTotal/haveCounts come from urrCounts, computed by the caller
// under s.mu.
func applyUpdateURR(sess *Session, uurr *ie.IE, currentTotal uint64, haveCounts bool) (zeroQuota bool, err error) {
	children, err := uurr.Children()
	if err != nil {
		return false, fmt.Errorf("Update URR: %w", err)
	}
	urrIDIE := ie.Find(children, ie.TypeURRID)
	if urrIDIE == nil {
		return false, fmt.Errorf("Update URR missing mandatory URR ID (Table 7.5.4.4)")
	}
	urrID, err := urrIDIE.URRIDValue()
	if err != nil {
		return false, err
	}
	urr, ok := sess.URRs[urrID]
	if !ok {
		return false, fmt.Errorf("Update URR references unknown URR ID %d", urrID)
	}
	if vtIE := ie.Find(children, ie.TypeVolumeThreshold); vtIE != nil {
		threshold, err := vtIE.VolumeThresholdValue()
		if err != nil {
			return false, fmt.Errorf("Volume Threshold: %w", err)
		}
		urr.HasThreshold = true
		urr.Threshold = threshold
	}
	if farIE := ie.Find(children, ie.TypeFARID); farIE != nil {
		// Table 7.5.4.4: "FAR ID for Quota Action | C | This IE shall be
		// present if the FAR ID for Quota Action IE needs to be modified"
		// (audit C-4). The FAR must exist once the whole request is
		// applied — see validateQuotaActionFARs.
		id, err := farIE.FARIDValue()
		if err != nil {
			return false, fmt.Errorf("FAR ID for Quota Action: %w", err)
		}
		urr.QuotaActionFARID = id
	}
	if vqIE := ie.Find(children, ie.TypeVolumeQuota); vqIE != nil {
		quota, err := vqIE.VolumeQuotaValue()
		if err != nil {
			return false, fmt.Errorf("Volume Quota: %w", err)
		}
		urr.HasQuota = true
		urr.Quota = quota
		urr.QuotaBaseline = urr.ReportBaselineUL + urr.ReportBaselineDL
		used := uint64(0)
		if haveCounts && currentTotal > urr.QuotaBaseline {
			used = currentTotal - urr.QuotaBaseline
		}
		urr.QuotaExhausted = quota.HasTotal && used >= quota.Total
		zeroQuota = quota.HasTotal && quota.Total == 0
	}
	return zeroQuota, nil
}

// validateQuotaActionFARs checks that every URR's FAR ID for Quota Action
// names a FAR of the session (audit C-4): Table 7.5.2.4-1 — "the
// identifier of the substitute FAR the UP function shall apply".
func validateQuotaActionFARs(sess *Session) error {
	for _, urr := range sess.URRs {
		if urr.QuotaActionFARID == 0 {
			continue
		}
		if _, ok := sess.FARs[urr.QuotaActionFARID]; !ok {
			return fmt.Errorf("URR %d: FAR ID for Quota Action %d is not a FAR of the session", urr.ID, urr.QuotaActionFARID)
		}
	}
	return nil
}

// buildTrafficEndpoint decodes one Create Traffic Endpoint (TS 29.244
// Rel-15 Table 7.5.2.7-1; audit C-4) and allocates its F-TEID. M: Traffic
// Endpoint ID. O: Local F-TEID ("The CP function shall set the CHOOSE
// (CH) bit to 1 if the UP function supports the allocation of F-TEID"),
// UE IP address. A Local F-TEID without CHOOSE is rejected: this UPF
// allocates F-TEIDs (FTUP), and §5.5.3 forbids mixing allocation options.
// created is the Created Traffic Endpoint IE to return when a TEID was
// allocated (Table 7.5.3.5-1).
func (s *Server) buildTrafficEndpoint(cte *ie.IE) (te *TrafficEndpoint, created *ie.IE, err error) {
	children, err := cte.Children()
	if err != nil {
		return nil, nil, fmt.Errorf("Create Traffic Endpoint: %w", err)
	}
	idIE := ie.Find(children, ie.TypeTrafficEndpointID)
	if idIE == nil {
		return nil, nil, fmt.Errorf("Create Traffic Endpoint missing mandatory Traffic Endpoint ID (Table 7.5.2.7-1)")
	}
	id, err := idIE.TrafficEndpointIDValue()
	if err != nil {
		return nil, nil, err
	}
	te = &TrafficEndpoint{ID: id}
	if ueIE := ie.Find(children, ie.TypeUEIPAddress); ueIE != nil {
		addr, err := ueIE.UEIPAddressValue()
		if err != nil {
			return nil, nil, fmt.Errorf("Create Traffic Endpoint UE IP Address: %w", err)
		}
		te.UEIP, te.UEIPv6 = addr.IPv4, addr.IPv6
	}
	if fteidIE := ie.Find(children, ie.TypeFTEID); fteidIE != nil {
		_, isChoose, err := fteidIE.FTEIDPFCPValue()
		if err != nil {
			return nil, nil, fmt.Errorf("Create Traffic Endpoint F-TEID: %w", err)
		}
		if !isChoose {
			return nil, nil, fmt.Errorf("Create Traffic Endpoint: Local F-TEID without CHOOSE; this UP function allocates F-TEIDs (§5.5.3)")
		}
		t, err := s.teids.Alloc()
		if err != nil {
			return nil, nil, fmt.Errorf("Traffic Endpoint TEID allocation: %w", err)
		}
		te.LocalTEID = t
		created = ie.NewCreatedTrafficEndpoint(ie.NewTrafficEndpointID(id), ie.NewFTEIDv4(t, s.nodeIP))
	}
	return te, created, nil
}

// buildRemoveTrafficEndpointID decodes a Remove Traffic Endpoint (Table
// 7.5.4.14-1: "Traffic Endpoint ID | M").
func buildRemoveTrafficEndpointID(rte *ie.IE) (uint8, error) {
	children, err := rte.Children()
	if err != nil {
		return 0, fmt.Errorf("Remove Traffic Endpoint: %w", err)
	}
	idIE := ie.Find(children, ie.TypeTrafficEndpointID)
	if idIE == nil {
		return 0, fmt.Errorf("Remove Traffic Endpoint missing mandatory Traffic Endpoint ID (Table 7.5.4.14-1)")
	}
	return idIE.TrafficEndpointIDValue()
}

// buildRemovePDR/FAR/QER decode a Remove PDR/FAR/QER grouped IE per TS
// 29.244 Rel-15 Table 7.5.4.6-1/7.5.4.7/7.5.4.9 (Stage B Phase 8). Each
// contains only its rule's ID (M) — the rule is looked up and removed by
// the caller.
func buildRemovePDRID(rpdr *ie.IE) (uint16, error) {
	children, err := rpdr.Children()
	if err != nil {
		return 0, fmt.Errorf("Remove PDR: %w", err)
	}
	idIE := ie.Find(children, ie.TypePDRID)
	if idIE == nil {
		return 0, fmt.Errorf("Remove PDR missing mandatory PDR ID (Table 7.5.4.6-1)")
	}
	return idIE.PDRIDValue()
}

func buildRemoveFARID(rfar *ie.IE) (uint32, error) {
	children, err := rfar.Children()
	if err != nil {
		return 0, fmt.Errorf("Remove FAR: %w", err)
	}
	idIE := ie.Find(children, ie.TypeFARID)
	if idIE == nil {
		return 0, fmt.Errorf("Remove FAR missing mandatory FAR ID (Table 7.5.4.7)")
	}
	return idIE.FARIDValue()
}

func buildRemoveQERID(rqer *ie.IE) (uint32, error) {
	children, err := rqer.Children()
	if err != nil {
		return 0, fmt.Errorf("Remove QER: %w", err)
	}
	idIE := ie.Find(children, ie.TypeQERID)
	if idIE == nil {
		return 0, fmt.Errorf("Remove QER missing mandatory QER ID (Table 7.5.4.9)")
	}
	return idIE.QERIDValue()
}

func (s *Server) handleSessionModification(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	req, err := message.ParseSessionModificationRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Modification Request", "from", addr, "error", err)
		return
	}
	if s.rejectUnassociated(conn, addr, req.SequenceNumber, message.MarshalSessionModificationResponse) {
		return
	}
	// Stage B Phase 8's Create FAR handling needs buildFARFromCreateFAR +
	// supportsNetworkInstance, and supportsNetworkInstance takes s.mu
	// itself (sync.Mutex is not reentrant) — so Create FAR construction
	// and Network-Instance validation must happen *before* the lock below
	// is acquired, exactly like handleSessionEstablishment already does
	// it outside any lock. Only the actual sess.FARs[...] = far
	// assignment happens under the lock, alongside everything else.
	var preBuiltFARs []*FAR
	for _, cfar := range req.CreateFARs {
		far, err := buildFARFromCreateFAR(cfar)
		if err != nil {
			s.log.Warn("PFCP: Session Modification rejected — bad Create FAR", "from", addr, "error", err)
			resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, 0, ie.CauseMandatoryIEIncorrect)
			_ = conn.Reply(addr, resp)
			return
		}
		if !s.supportsNetworkInstance(far.NetworkInstance) {
			s.log.Warn("PFCP: Session Modification rejected — unsupported Network Instance", "from", addr, "far_id", far.ID, "network_instance", far.NetworkInstance)
			resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, 0, ie.CauseRuleCreationFailure, ie.NewFailedRuleID(ie.RuleIDTypeFAR, far.ID))
			_ = conn.Reply(addr, resp)
			return
		}
		preBuiltFARs = append(preBuiltFARs, far)
	}

	// All mutation below must happen under s.mu, not just the session
	// lookup — applyUpdateFAR mutates *FAR fields in place and the
	// Create/Remove paths mutate sess's PDR/FAR/QER maps directly, all of
	// which can be read concurrently by anything holding a Session()
	// snapshot (e.g. Handle running for a different peer, or a
	// diagnostics caller). Do not unlock between lookup and mutation, and
	// do not call anything that itself takes s.mu inside this section
	// (see preBuiltFARs above — this deadlocked once already during this
	// phase's own smoke testing before the fix).
	// Audit H-3/H-4: the whole request is applied to a copy of the
	// session, and the copy replaces the stored session only if every
	// step succeeds and the dataplane accepts it — a rejected request
	// leaves both the PFCP state and the dataplane exactly as they were.
	// compileMu (the session-mutation lock) is held throughout, so no
	// other mutation can touch this session between copy and commit.
	s.compileMu.Lock()
	defer s.compileMu.Unlock()

	s.mu.Lock()
	old, ok := s.sessions[hdr.SEID]
	// A session established by a different CP function is answered exactly
	// like an unknown one (audit H-9): for this peer the F-SEID is unknown
	// — §6.3.3.3 "send the PFCP Session Modification Response message with
	// a rejection cause value set to "Session context not found" if the
	// F-SEID included in the PFCP Session Modification Request message is
	// unknown".
	if ok && !old.ownedBy(addr) {
		s.log.Warn("PFCP: Session Modification for a session owned by another CP function — rejected", "from", addr, "up_seid", hdr.SEID)
		ok = false
	}
	if !ok {
		s.mu.Unlock()
		// Per TS 29.244 Rel-15 §7.2.2.4.2: unknown SEID -> "Session context
		// not found", response header SEID set to 0.
		resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, 0, ie.CauseSessionContextNotFound)
		_ = conn.Reply(addr, resp)
		return
	}
	sess := copySession(old)
	compiler := s.compiler
	s.mu.Unlock()
	// old is not mutated below, and every other mutator holds compileMu,
	// so sess (the working copy) and old can be read without s.mu.

	var applyErr error
	var createdPDRs []*ie.IE
	// allocatedTEIDs are freed if the request fails; releasedTEIDs (from
	// Remove PDR) only once it has succeeded — until then the old PDRs
	// still own them.
	var allocatedTEIDs, releasedTEIDs []uint32
	// zeroQuotaURRs get a usage report once the request is committed
	// (§5.2.2.3.1, audit C-4).
	var zeroQuotaURRs []uint32
	if sess.TrafficEndpoints == nil {
		sess.TrafficEndpoints = make(map[uint8]*TrafficEndpoint)
	}

	for _, ufar := range req.UpdateFARs {
		if err := applyUpdateFAR(sess, ufar); err != nil {
			applyErr = err
			break
		}
	}
	if applyErr == nil {
		for _, uqer := range req.UpdateQERs {
			if err := applyUpdateQER(sess, uqer); err != nil {
				applyErr = err
				break
			}
		}
	}
	// Update URR (Gy quota renewal): each URR's current counters are read
	// fresh, since a request could carry several Update URRs.
	if applyErr == nil {
		for _, uurr := range req.UpdateURRs {
			children, cerr := uurr.Children()
			if cerr != nil {
				applyErr = fmt.Errorf("Update URR: %w", cerr)
				break
			}
			var currentTotal uint64
			var haveCounts bool
			if urrIDIE := ie.Find(children, ie.TypeURRID); urrIDIE != nil {
				if urrID, idErr := urrIDIE.URRIDValue(); idErr == nil {
					if urr, ok := sess.URRs[urrID]; ok {
						var ul, dl uint64
						s.mu.Lock() // urrCounts reads the stats reader under s.mu
						ul, dl, haveCounts = s.urrCounts(sess, urr)
						s.mu.Unlock()
						currentTotal = ul + dl
					}
				}
			}
			zero, err := applyUpdateURR(sess, uurr, currentTotal, haveCounts)
			if err != nil {
				applyErr = err
				break
			}
			if zero {
				if urrID, idErr := ie.Find(children, ie.TypeURRID).URRIDValue(); idErr == nil {
					zeroQuotaURRs = append(zeroQuotaURRs, urrID)
				}
			}
		}
	}

	// Audit C-4: Create Traffic Endpoint before the PDRs that refer to it.
	if applyErr == nil {
		for _, cte := range req.CreateTrafficEndpoints {
			te, createdIE, err := s.buildTrafficEndpoint(cte)
			if err != nil {
				applyErr = err
				break
			}
			if te.LocalTEID != 0 {
				allocatedTEIDs = append(allocatedTEIDs, te.LocalTEID)
			}
			if _, dup := sess.TrafficEndpoints[te.ID]; dup {
				applyErr = fmt.Errorf("Create Traffic Endpoint: Traffic Endpoint ID %d already exists", te.ID)
				break
			}
			sess.TrafficEndpoints[te.ID] = te
			if createdIE != nil {
				createdPDRs = append(createdPDRs, createdIE)
			}
		}
	}

	// Stage B Phase 8: Create PDR/FAR/QER (dedicated bearer add). Order
	// matches handleSessionEstablishment: PDR (may allocate a TEID) before
	// FAR (already built/validated above) before nothing further for QER.
	if applyErr == nil {
		for _, cpdr := range req.CreatePDRs {
			pdr, teidAllocated, createdIE, err := s.buildPDRFromCreatePDR(cpdr, sess.TrafficEndpoints)
			if err != nil {
				applyErr = fmt.Errorf("Create PDR: %w", err)
				break
			}
			if teidAllocated {
				allocatedTEIDs = append(allocatedTEIDs, pdr.LocalTEID)
			}
			sess.PDRs[pdr.ID] = pdr
			if createdIE != nil {
				createdPDRs = append(createdPDRs, createdIE)
			}
		}
	}
	if applyErr == nil {
		for _, cqer := range req.CreateQERs {
			qer, err := buildQERFromCreateQER(cqer)
			if err != nil {
				applyErr = fmt.Errorf("Create QER: %w", err)
				break
			}
			sess.QERs[qer.ID] = qer
		}
	}
	if applyErr == nil {
		for _, far := range preBuiltFARs {
			sess.FARs[far.ID] = far
		}
	}

	// Remove PDR/FAR/QER (dedicated bearer removal). A removed uplink
	// PDR's UPF-allocated TEID is released after commit, mirroring
	// handleSessionDeletion's per-PDR cleanup.
	if applyErr == nil {
		for _, rpdr := range req.RemovePDRs {
			pdrID, err := buildRemovePDRID(rpdr)
			if err != nil {
				applyErr = fmt.Errorf("Remove PDR: %w", err)
				break
			}
			if pdr, ok := sess.PDRs[pdrID]; ok {
				if pdr.LocalTEID != 0 && !pdr.HasTrafficEndpoint {
					releasedTEIDs = append(releasedTEIDs, pdr.LocalTEID)
				}
				s.retirePDRCounter(sess, pdr)
				delete(sess.PDRs, pdrID)
			}
		}
	}
	if applyErr == nil {
		for _, rfar := range req.RemoveFARs {
			farID, err := buildRemoveFARID(rfar)
			if err != nil {
				applyErr = fmt.Errorf("Remove FAR: %w", err)
				break
			}
			delete(sess.FARs, farID)
			// A removed FAR can no longer be a quota action: the URR falls
			// back to stopping forwarding (§5.2.2.2.1, audit C-4).
			for _, urr := range sess.URRs {
				if urr.QuotaActionFARID == farID {
					urr.QuotaActionFARID = 0
				}
			}
		}
	}
	if applyErr == nil {
		for _, rqer := range req.RemoveQERs {
			qerID, err := buildRemoveQERID(rqer)
			if err != nil {
				applyErr = fmt.Errorf("Remove QER: %w", err)
				break
			}
			delete(sess.QERs, qerID)
		}
	}
	// Remove Traffic Endpoint (audit C-4): Table 7.5.4.1-1 "All the PDRs
	// that refer to the removed Traffic Endpoint shall be deleted", and
	// §5.5.3 frees its F-TEID.
	if applyErr == nil {
		for _, rte := range req.RemoveTrafficEndpoints {
			teID, err := buildRemoveTrafficEndpointID(rte)
			if err != nil {
				applyErr = err
				break
			}
			te, ok := sess.TrafficEndpoints[teID]
			if !ok {
				continue
			}
			for id, pdr := range sess.PDRs {
				if pdr.HasTrafficEndpoint && pdr.TrafficEndpointID == teID {
					s.retirePDRCounter(sess, pdr)
					delete(sess.PDRs, id)
				}
			}
			if te.LocalTEID != 0 {
				releasedTEIDs = append(releasedTEIDs, te.LocalTEID)
			}
			delete(sess.TrafficEndpoints, teID)
		}
	}
	if applyErr == nil {
		applyErr = validateQuotaActionFARs(sess)
	}

	cpSEID, upSEID := old.CPSEID, old.UPSEID
	freeAllocated := func() {
		for _, t := range allocatedTEIDs {
			s.teids.Free(t)
		}
	}
	if applyErr != nil {
		freeAllocated()
		s.log.Warn("PFCP: Session Modification rejected", "from", addr, "cp_seid", cpSEID, "error", applyErr)
		resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, cpSEID, ie.CauseMandatoryIEIncorrect)
		_ = conn.Reply(addr, resp)
		return
	}

	// Program the dataplane before committing (audit H-4): if it cannot
	// apply the new rules, restore the old ones and reject.
	if compiler != nil {
		if err := compiler.UpdateSession(copySession(sess)); err != nil {
			if rerr := compiler.UpdateSession(copySession(old)); rerr != nil {
				s.log.Error("PFCP: dataplane could not be restored after a failed Session Modification", "up_seid", upSEID, "error", rerr)
			}
			freeAllocated()
			cause, extra := dataplaneRejection(err)
			s.log.Error("PFCP: Session Modification rejected — dataplane could not apply the rules", "from", addr, "up_seid", upSEID, "cause", cause, "error", err)
			resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, cpSEID, cause, extra...)
			_ = conn.Reply(addr, resp)
			return
		}
	}

	s.mu.Lock()
	s.sessions[upSEID] = sess
	s.mu.Unlock()
	for _, t := range releasedTEIDs {
		s.teids.Free(t)
	}

	resp, err := message.MarshalSessionModificationResponseWithCreatedPDRs(req.SequenceNumber, cpSEID, ie.CauseRequestAccepted, createdPDRs)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Modification Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Session Modification Response", "to", addr, "error", err)
		return
	}
	if len(zeroQuotaURRs) > 0 {
		s.reportZeroQuota(upSEID, zeroQuotaURRs)
	}
	s.log.Info("PFCP: session modified", "from", addr, "up_seid", upSEID,
		"update_fars", len(req.UpdateFARs), "update_qers", len(req.UpdateQERs),
		"create_pdrs", len(req.CreatePDRs), "create_fars", len(req.CreateFARs), "create_qers", len(req.CreateQERs),
		"remove_pdrs", len(req.RemovePDRs), "remove_fars", len(req.RemoveFARs), "remove_qers", len(req.RemoveQERs))
}

// applyUpdateFAR decodes and applies one Update FAR grouped IE per TS
// 29.244 Rel-15 Table 7.5.4.3-1/7.5.4.3-2. "The IEs which do not need to
// be modified shall not be included" — only present fields are changed.
func applyUpdateFAR(sess *Session, ufar *ie.IE) error {
	children, err := ufar.Children()
	if err != nil {
		return fmt.Errorf("Update FAR: %w", err)
	}
	farIDIE := ie.Find(children, ie.TypeFARID)
	if farIDIE == nil {
		return fmt.Errorf("Update FAR missing mandatory FAR ID (Table 7.5.4.3-1)")
	}
	farID, err := farIDIE.FARIDValue()
	if err != nil {
		return err
	}
	far, ok := sess.FARs[farID]
	if !ok {
		return fmt.Errorf("Update FAR references unknown FAR ID %d", farID)
	}
	if actionIE := ie.Find(children, ie.TypeApplyAction); actionIE != nil {
		action, err := actionIE.ApplyActionValue()
		if err != nil {
			return err
		}
		far.ApplyAction = action
	}
	if ufpIE := ie.Find(children, ie.TypeUpdateForwardingParameters); ufpIE != nil {
		ufpChildren, err := ufpIE.Children()
		if err != nil {
			return fmt.Errorf("Update Forwarding Parameters: %w", err)
		}
		if diIE := ie.Find(ufpChildren, ie.TypeDestinationInterface); diIE != nil {
			di, err := diIE.DestinationInterfaceValue()
			if err != nil {
				return err
			}
			far.DestInterface = di
		}
		if ohcIE := ie.Find(ufpChildren, ie.TypeOuterHeaderCreation); ohcIE != nil {
			ohc, err := ohcIE.OuterHeaderCreationValue()
			if err != nil {
				return fmt.Errorf("Outer Header Creation: %w", err)
			}
			far.HasOHC = true
			far.OHCDesc = ohc.Description
			far.OHCTEID = ohc.TEID
			far.OHCIPv4 = ohc.IPv4
		}
		// Table 7.5.4.3-2: "Transport Level Marking | C | This IE shall
		// only be provided if it is changed" (found with audit M-15: it
		// was ignored, so a FAR created without Forwarding Parameters
		// could never get its marking).
		if tlmIE := ie.Find(ufpChildren, ie.TypeTransportLevelMarking); tlmIE != nil {
			dscp, err := tlmIE.TransportLevelMarkingValue()
			if err != nil {
				return fmt.Errorf("Transport Level Marking: %w", err)
			}
			far.HasTransportLevelMarking, far.DSCP = true, dscp
		}
		// Table 7.5.4.3-2: Redirect Information "shall be present if the
		// instructions regarding the redirection of traffic by the UP
		// function need to be modified" (audit C-4).
		if riIE := ie.Find(ufpChildren, ie.TypeRedirectInformation); riIE != nil {
			ri, err := riIE.RedirectInformationValue()
			if err != nil {
				return fmt.Errorf("Redirect Information: %w", err)
			}
			far.HasRedirect, far.Redirect = true, ri
		}
	}
	return nil
}

// finalUsageReports builds the type-79 Usage Reports for a session being
// deleted, read before the dataplane drops its counters. TS 29.244 Rel-15
// §5.2.2.3.1: "At the PFCP session termination, the UP function shall
// indicate to the CP function, in the PFCP Session Deletion Response, the
// resources that have been consumed for each URR that was provisioned in
// the PFCP session since the last usage report (respective to each URR)."
// Table 7.5.7.1-1: Usage Report C, present "if a URR had been provisioned
// ... and traffic usage measurements for that URR are available" — none
// are available without a StatsReader. Must be called with s.mu held.
func (s *Server) finalUsageReports(sess *Session) []*ie.IE {
	var reports []*ie.IE
	now := time.Now()
	for _, urr := range sess.URRs {
		ul, dl, ok := s.urrCounts(sess, urr)
		if !ok || ul < urr.ReportBaselineUL || dl < urr.ReportBaselineDL {
			continue
		}
		reports = append(reports, s.takeUsageReport(urr, ul, dl, ie.UsageReportTrigger{Termination: true}, now, ie.NewUsageReportDeletion))
	}
	return reports
}

func (s *Server) handleSessionDeletion(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	req, err := message.ParseSessionDeletionRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Deletion Request", "from", addr, "error", err)
		return
	}
	if s.rejectUnassociated(conn, addr, req.SequenceNumber, message.MarshalSessionDeletionResponse) {
		return
	}
	s.compileMu.Lock()
	defer s.compileMu.Unlock()
	s.mu.Lock()
	sess, ok := s.sessions[hdr.SEID]
	// Same ownership rule as Session Modification (audit H-9) — §6.3.4.3:
	// "Session context not found" if the F-SEID "is unknown". Checked
	// before anything is removed.
	if ok && !sess.ownedBy(addr) {
		s.log.Warn("PFCP: Session Deletion for a session owned by another CP function — rejected", "from", addr, "up_seid", hdr.SEID)
		ok = false
	}
	var usageReports []*ie.IE
	if ok {
		delete(s.sessions, hdr.SEID)
		usageReports = s.finalUsageReports(sess)
	}
	compiler := s.compiler
	s.mu.Unlock()
	if !ok {
		resp, _ := message.MarshalSessionDeletionResponse(req.SequenceNumber, 0, ie.CauseSessionContextNotFound)
		_ = conn.Reply(addr, resp)
		return
	}

	// sess was already removed from s.sessions under s.mu above, so it is
	// unreachable from any concurrent Handle() call — safe to read without
	// copying, unlike Session()'s documented live-map case.
	s.releaseSessionResources(compiler, sess)
	resp, err := message.MarshalSessionDeletionResponse(req.SequenceNumber, sess.CPSEID, ie.CauseRequestAccepted, usageReports...)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Deletion Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Session Deletion Response", "to", addr, "error", err)
		return
	}
	s.log.Info("PFCP: session deleted", "from", addr, "up_seid", sess.UPSEID)
}
