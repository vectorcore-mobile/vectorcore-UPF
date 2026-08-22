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
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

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
	// QERID is this PDR's associated QER (Table 7.5.2.2-1's QER ID, C:
	// "present if a QoS enforcement or QoS marking action shall be
	// applied to packets matching this PDR" — Stage B Phase 7). 0 means
	// no QER is associated (0 is never a QER function's own valid QER ID
	// per this codebase's allocation, which starts at 1 — see
	// internal/smf/dataplane).
	QERID uint32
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
type URR struct {
	ID uint32
	// HasThreshold/Threshold and HasQuota/Quota are this URR's configured
	// Volume Threshold/Quota (Table 7.5.2.4-1's C conditions — present iff
	// volume-based measurement is used and reporting/quota-provisioning
	// is requested; this project always sends both together, see
	// internal/smf/dataplane.Provision's Create URR construction).
	HasThreshold bool
	Threshold    ie.Volume
	HasQuota     bool
	Quota        ie.Volume
	// BaselineBytes is the cumulative BPF counter value (uplink+downlink)
	// at the time this URR was created or last had its quota reset — the
	// measurement/report only ever covers usage since this baseline, not
	// the BPF counter's own lifetime total (which persists across
	// multiple URR quota periods for the same session).
	BaselineBytes uint64
	// Reported is set once this quota period's threshold/quota crossing
	// has already triggered a Session Report Request, so the polling loop
	// doesn't send a duplicate for the same crossing on its next tick.
	Reported bool
	// NextURSEQN is this URR's next Usage Report sequence number
	// (§8.2.71 — "shall uniquely identify the Usage Report for the URR"),
	// a simple per-URR monotonic counter.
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
	u := &URR{ID: urrID}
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
	associated map[string]struct{} // peer addr strings with an active PFCP Association
	sessions   map[uint64]*Session // by UP-SEID

	compiler DataplaneCompiler // nil until SetCompiler is called (Stage A Phase 4)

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

// DataplaneCompiler is the seam between this PFCP server's authoritative
// PDR/FAR session state and whatever actually forwards packets (Stage A
// Phase 4: the XDP/eBPF dataplane in internal/dataplane/bpf). Per rule
// C21, this package owns the policy model; a DataplaneCompiler
// implementation is a derived, replaceable projection of it — this
// interface is defined here (the consumer) rather than in the bpf package
// so pfcpserver has no compile-time dependency on BPF specifics.
//
// Install/Update/Remove are called synchronously after the corresponding
// PFCP operation has already succeeded and this server's own session map
// has already been updated/removed — an error here does not roll back the
// PFCP-level response (the CP function has already been told the session
// exists; a dataplane-programming failure is a fast-path outage for that
// session, logged, not a protocol-level failure). This mirrors
// vectorcore-sgw's own PFCP-success-then-best-effort-dataplane-sync
// ordering.
type DataplaneCompiler interface {
	InstallSession(sess *Session) error
	UpdateSession(sess *Session) error
	RemoveSession(sess *Session) error
}

// SetCompiler installs the dataplane compiler. Must be called before any
// PFCP session traffic arrives to take effect for that traffic; safe to
// call once at startup (not safe for concurrent use with itself).
func (s *Server) SetCompiler(c DataplaneCompiler) {
	s.compiler = c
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

// RuleCounterIDFunc computes the same counter ID the dataplane compiler
// used to install a PDR's stats entry — implemented by bpf.RuleCounterID.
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

// PollURRs is one polling pass (Stage C Phase 10): for every session's
// every URR with a configured Volume Quota, sum the BPF byte counters
// (internal/upf/metrics.StatsReader, via SetStatsReader) of every PDR
// referencing that URR since URR.BaselineBytes (Stage C Phase 10b fixed a
// real bug here: BaselineBytes was documented but never actually
// subtracted before that phase — see
// docs/compliance/phase10b-gy-ocs-client.md), and — the first time
// cumulative usage-since-baseline reaches the Quota — send a PFCP Session
// Report Request (Usage Report Trigger = VOLQU) to the CP function. Quota
// renewal after a report (a CCA-U-granted new quota from Gy) is handled
// by applyUpdateURR/handleSessionModification's Update URR path (Stage C
// Phase 10b), which resets both BaselineBytes and Reported — see
// docs/compliance/phase10b-gy-ocs-client.md. Remaining documented scope
// cut: this project does not separately fire Volume Threshold (this
// project's Create URR always sets Threshold == Quota, so a distinct
// pre-warning report would be redundant with the Quota report).
// No-ops entirely if SetStatsReader/SetConn were never called (nil
// dependency = feature inert, matching DataplaneCompiler).
func (s *Server) PollURRs(ctx context.Context) {
	s.mu.Lock()
	stats := s.stats
	ruleCounterID := s.statsRuleCounterID
	conn := s.conn
	if stats == nil || ruleCounterID == nil || conn == nil {
		s.mu.Unlock()
		return
	}
	type pending struct {
		sess  *Session
		urr   *URR
		total uint64
	}
	var toReport []pending
	for _, sess := range s.sessions {
		for _, urr := range sess.URRs {
			if !urr.HasQuota || urr.Reported {
				continue
			}
			var rawTotal uint64
			for _, pdr := range sess.PDRs {
				if pdr.URRID != urr.ID {
					continue
				}
				counterID := ruleCounterID(sess.UPSEID, pdr.ID)
				_, byteCount, ok := stats.ReadStats(counterID)
				if ok {
					rawTotal += byteCount
				}
			}
			// total is usage *since this URR's current quota period
			// began* (BaselineBytes — set at Create URR, and reset by
			// each Update URR/Gy quota renewal, Stage C Phase 10b), not
			// the BPF counter's own lifetime total, which persists across
			// quota periods for the same session (URR.BaselineBytes's own
			// doc comment). rawTotal is monotonically non-decreasing and
			// BaselineBytes is only ever set to a rawTotal snapshot, so
			// this cannot underflow.
			total := rawTotal - urr.BaselineBytes
			if total >= urr.Quota.Total {
				urr.Reported = true // mark under s.mu, before releasing it
				toReport = append(toReport, pending{sess: sess, urr: urr, total: total})
			}
		}
	}
	s.mu.Unlock()

	// Send outside s.mu — Session Report Request is a network round trip
	// (conn.Send waits for the Response), matching every other phase's
	// "no I/O while holding the session lock" discipline.
	for _, p := range toReport {
		s.sendUsageReport(ctx, conn, p.sess, p.urr, p.total)
	}
}

func (s *Server) sendUsageReport(ctx context.Context, conn *transport.Conn, sess *Session, urr *URR, totalBytes uint64) {
	if sess.CPPFCPReportAddr == nil {
		s.log.Warn("PFCP: URR quota reached but no CP report address stored, cannot send Session Report Request",
			"up_seid", sess.UPSEID, "urr_id", urr.ID)
		return
	}
	seqn := urr.NextURSEQN
	urr.NextURSEQN++
	usageReport := ie.NewUsageReport(
		ie.NewURRID(urr.ID),
		ie.NewURSEQN(seqn),
		ie.NewUsageReportTrigger(ie.UsageReportTrigger{VolumeQuota: true}),
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: totalBytes}),
	)
	seq := conn.AllocSeq()
	raw, err := message.MarshalSessionReportRequest(seq, sess.CPSEID, ie.NewReportTypeUsageReport(), []*ie.IE{usageReport})
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Report Request", "up_seid", sess.UPSEID, "urr_id", urr.ID, "error", err)
		return
	}
	respRaw, err := conn.Send(ctx, sess.CPPFCPReportAddr, raw)
	if err != nil {
		s.log.Warn("PFCP: Session Report Request failed", "up_seid", sess.UPSEID, "urr_id", urr.ID, "to", sess.CPPFCPReportAddr, "error", err)
		return
	}
	resp, err := message.ParseSessionReportResponse(respRaw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Report Response", "up_seid", sess.UPSEID, "urr_id", urr.ID, "error", err)
		return
	}
	cause, _ := resp.Cause.CauseValue()
	s.log.Info("PFCP: Session Report Request (Volume Quota exhausted) sent", "up_seid", sess.UPSEID, "urr_id", urr.ID, "total_bytes", totalBytes, "cause", cause)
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
		associated: make(map[string]struct{}),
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
	resp, err := message.MarshalHeartbeatResponse(req, s.recoveryTS)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Heartbeat Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Heartbeat Response", "to", addr, "error", err)
	}
}

func (s *Server) handleAssociationSetup(conn *transport.Conn, addr *net.UDPAddr, raw []byte) {
	req, err := message.ParseAssociationSetupRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Association Setup Request", "from", addr, "error", err)
		return
	}
	s.mu.Lock()
	s.associated[addr.String()] = struct{}{}
	s.mu.Unlock()

	resp, err := message.MarshalAssociationSetupResponse(
		req, ie.CauseRequestAccepted, ie.NewNodeIDIPv4(s.nodeIP), s.recoveryTS,
		ie.NewUPFunctionFeatures(ie.UPFunctionFeaturesFTUP|ie.UPFunctionFeaturesHEEU),
	)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Association Setup Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Association Setup Response", "to", addr, "error", err)
		return
	}
	s.log.Info("PFCP: association established", "peer", addr)
}

func (s *Server) isAssociated(addr *net.UDPAddr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.associated[addr.String()]
	return ok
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
	}

	var createdPDRs []*ie.IE
	var allocatedTEIDs []uint32
	fail := func(cause uint8) {
		for _, t := range allocatedTEIDs {
			s.teids.Free(t)
		}
		s.replyEstablishmentReject(conn, addr, req, cause)
	}

	for _, cpdr := range req.CreatePDRs {
		pdr, teidAllocated, createdIE, err := s.buildPDRFromCreatePDR(cpdr)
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
			fail(ie.CauseRuleCreationFailure)
			return
		}
		sess.FARs[far.ID] = far
	}

	upSEID, err := s.seids.Alloc()
	if err != nil {
		s.log.Error("PFCP: SEID allocation failed", "from", addr, "error", err)
		fail(ie.CauseSystemFailure)
		return
	}
	sess.UPSEID = upSEID

	s.mu.Lock()
	s.sessions[upSEID] = sess
	s.mu.Unlock()

	if s.compiler != nil {
		if err := s.compiler.InstallSession(copySession(sess)); err != nil {
			s.log.Error("PFCP: dataplane compiler failed to install session — session exists at the PFCP level but has no fast path", "up_seid", upSEID, "error", err)
		}
	}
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

func (s *Server) replyEstablishmentReject(conn *transport.Conn, addr *net.UDPAddr, req *message.SessionEstablishmentRequest, cause uint8) {
	resp, err := message.MarshalSessionEstablishmentResponse(req.SequenceNumber, 0, cause, ie.NewNodeIDIPv4(s.nodeIP), nil, nil)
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
func (s *Server) buildPDRFromCreatePDR(cpdr *ie.IE) (*PDR, bool, *ie.IE, error) {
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
	if qerIDIE := ie.Find(children, ie.TypeQERID); qerIDIE != nil {
		qerID, err := qerIDIE.QERIDValue()
		if err != nil {
			return nil, false, nil, err
		}
		pdr.QERID = qerID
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
	return nil
}

// urrCumulativeBytes sums the BPF byte counters (uplink+downlink) of every
// PDR associated with urr, per TS 29.244's Volume Measurement being an
// aggregate over the URR's whole traffic, not per-PDR. Must be called
// while holding s.mu (same discipline as PollURRs, which this duplicates
// rather than factors fully into, since PollURRs iterates every session's
// every URR while this is called for one specific URR already resolved by
// the caller). Returns 0, false if s.stats/s.statsRuleCounterID are not
// installed (SetStatsReader never called — e.g. a UPF built without
// dataplane wiring, or a unit test that doesn't need it).
func (s *Server) urrCumulativeBytes(sess *Session, urr *URR) (uint64, bool) {
	if s.stats == nil || s.statsRuleCounterID == nil {
		return 0, false
	}
	var total uint64
	for _, pdr := range sess.PDRs {
		if pdr.URRID != urr.ID {
			continue
		}
		counterID := s.statsRuleCounterID(sess.UPSEID, pdr.ID)
		if _, byteCount, ok := s.stats.ReadStats(counterID); ok {
			total += byteCount
		}
	}
	return total, true
}

// applyUpdateURR applies one Update URR grouped IE (TS 29.244 Rel-15 Table
// 7.5.4.4, type=13 — see internal/pfcp/ie/urr.go's NewUpdateURR doc
// comment) to sess's stored URR state. M: URR ID. C: Volume Quota ("shall
// be present if... needs to be modified") — this project only ever sends
// Volume Quota alone (Gy CCA-U's Granted-Service-Unit re-provisioning an
// existing URR's quota after a Session Report), so Volume Threshold is
// accepted-but-optional here rather than required, matching rule C1's
// "C-IEs must not be rejected if absent" for a condition this project's
// own caller never triggers.
//
// currentBytes/haveBytes come from urrCumulativeBytes, computed by the
// caller while already holding s.mu — a new quota resets BaselineBytes to
// the current cumulative counter value (so PollURRs's next check measures
// usage against the *new* quota period, not usage accumulated since the
// URR was first created) and clears Reported (so the next crossing of the
// new quota is reported again, not suppressed by the previous period's
// flag).
func applyUpdateURR(sess *Session, uurr *ie.IE, currentBytes uint64, haveBytes bool) error {
	children, err := uurr.Children()
	if err != nil {
		return fmt.Errorf("Update URR: %w", err)
	}
	urrIDIE := ie.Find(children, ie.TypeURRID)
	if urrIDIE == nil {
		return fmt.Errorf("Update URR missing mandatory URR ID (Table 7.5.4.4)")
	}
	urrID, err := urrIDIE.URRIDValue()
	if err != nil {
		return err
	}
	urr, ok := sess.URRs[urrID]
	if !ok {
		return fmt.Errorf("Update URR references unknown URR ID %d", urrID)
	}
	if vqIE := ie.Find(children, ie.TypeVolumeQuota); vqIE != nil {
		quota, err := vqIE.VolumeQuotaValue()
		if err != nil {
			return fmt.Errorf("Volume Quota: %w", err)
		}
		urr.HasQuota = true
		urr.Quota = quota
		if haveBytes {
			urr.BaselineBytes = currentBytes
		}
		urr.Reported = false
	}
	if vtIE := ie.Find(children, ie.TypeVolumeThreshold); vtIE != nil {
		threshold, err := vtIE.VolumeThresholdValue()
		if err != nil {
			return fmt.Errorf("Volume Threshold: %w", err)
		}
		urr.HasThreshold = true
		urr.Threshold = threshold
	}
	return nil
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
			resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, 0, ie.CauseRuleCreationFailure)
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
	s.mu.Lock()
	sess, ok := s.sessions[hdr.SEID]
	if !ok {
		s.mu.Unlock()
		// Per TS 29.244 Rel-15 §7.2.2.4.2: unknown SEID -> "Session context
		// not found", response header SEID set to 0.
		resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, 0, ie.CauseSessionContextNotFound)
		_ = conn.Reply(addr, resp)
		return
	}

	var applyErr error
	var createdPDRs []*ie.IE
	var allocatedTEIDs []uint32
	rollback := func() {
		for _, t := range allocatedTEIDs {
			s.teids.Free(t)
		}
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
	// Stage C Phase 10b: Update URR (Gy CCA-U quota renewal). Each Update
	// URR's baseline reset needs this URR's *current* cumulative byte
	// count computed fresh (not once for the whole request), since a
	// request could in principle carry more than one Update URR for
	// different URRs with different PDRs/counters.
	if applyErr == nil {
		for _, uurr := range req.UpdateURRs {
			children, cerr := uurr.Children()
			if cerr != nil {
				applyErr = fmt.Errorf("Update URR: %w", cerr)
				break
			}
			var currentBytes uint64
			var haveBytes bool
			if urrIDIE := ie.Find(children, ie.TypeURRID); urrIDIE != nil {
				if urrID, idErr := urrIDIE.URRIDValue(); idErr == nil {
					if urr, ok := sess.URRs[urrID]; ok {
						currentBytes, haveBytes = s.urrCumulativeBytes(sess, urr)
					}
				}
			}
			if err := applyUpdateURR(sess, uurr, currentBytes, haveBytes); err != nil {
				applyErr = err
				break
			}
		}
	}

	// Stage B Phase 8: Create PDR/FAR/QER (dedicated bearer add). Order
	// matches handleSessionEstablishment: PDR (may allocate a TEID) before
	// FAR (already built/validated above) before nothing further for QER.
	if applyErr == nil {
		for _, cpdr := range req.CreatePDRs {
			pdr, teidAllocated, createdIE, err := s.buildPDRFromCreatePDR(cpdr)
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

	// Remove PDR/FAR/QER (dedicated bearer removal). Freeing a removed
	// uplink PDR's UPF-allocated TEID mirrors handleSessionDeletion's own
	// per-PDR cleanup (see that function) — a Remove PDR is the same
	// resource-release event, just scoped to one bearer instead of the
	// whole session.
	if applyErr == nil {
		for _, rpdr := range req.RemovePDRs {
			pdrID, err := buildRemovePDRID(rpdr)
			if err != nil {
				applyErr = fmt.Errorf("Remove PDR: %w", err)
				break
			}
			if pdr, ok := sess.PDRs[pdrID]; ok {
				if pdr.LocalTEID != 0 {
					s.teids.Free(pdr.LocalTEID)
				}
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

	cpSEID := sess.CPSEID
	upSEID := sess.UPSEID
	var sessSnapshot *Session
	if applyErr == nil {
		// Snapshot while still holding s.mu, same discipline as
		// copySession's own doc comment requires — do not read sess's
		// fields after unlocking.
		sessSnapshot = copySession(sess)
	} else {
		rollback()
	}
	s.mu.Unlock()

	if applyErr != nil {
		s.log.Warn("PFCP: Session Modification rejected", "from", addr, "cp_seid", cpSEID, "error", applyErr)
		resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, cpSEID, ie.CauseMandatoryIEIncorrect)
		_ = conn.Reply(addr, resp)
		return
	}

	if s.compiler != nil {
		if err := s.compiler.UpdateSession(sessSnapshot); err != nil {
			s.log.Error("PFCP: dataplane compiler failed to update session", "up_seid", upSEID, "error", err)
		}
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
	}
	return nil
}

func (s *Server) handleSessionDeletion(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	req, err := message.ParseSessionDeletionRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Deletion Request", "from", addr, "error", err)
		return
	}
	s.mu.Lock()
	sess, ok := s.sessions[hdr.SEID]
	if ok {
		delete(s.sessions, hdr.SEID)
	}
	s.mu.Unlock()
	if !ok {
		resp, _ := message.MarshalSessionDeletionResponse(req.SequenceNumber, 0, ie.CauseSessionContextNotFound)
		_ = conn.Reply(addr, resp)
		return
	}

	for _, pdr := range sess.PDRs {
		s.teids.Free(pdr.LocalTEID)
	}
	s.seids.Free(sess.UPSEID)

	if s.compiler != nil {
		// sess was already removed from s.sessions under s.mu above, so it
		// is unreachable from any concurrent Handle() call — safe to read
		// without copying, unlike Session()'s documented live-map case.
		if err := s.compiler.RemoveSession(sess); err != nil {
			s.log.Error("PFCP: dataplane compiler failed to remove session", "up_seid", sess.UPSEID, "error", err)
		}
	}
	resp, err := message.MarshalSessionDeletionResponse(req.SequenceNumber, sess.CPSEID, ie.CauseRequestAccepted)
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
