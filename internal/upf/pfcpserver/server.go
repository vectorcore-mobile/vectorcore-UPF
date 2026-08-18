// Package pfcpserver implements the UPF's PFCP server-side role per TS
// 29.244 Rel-15: Association Setup, Heartbeat, and PDR+FAR-only Session
// Establishment/Modification/Deletion. Per CLAUDE.md rule C21, the
// session/PDR/FAR state here is the authoritative policy model — there is
// no XDP/eBPF dataplane yet (Stage A Phase 4), and nothing in this
// package may be mistaken for BPF map state. This package moves zero
// packets; it only maintains PFCP-driven control state.
package pfcpserver

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"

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
	OuterHeaderRemoval bool
	FARID              uint32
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

// copySession deep-copies a Session's PDR/FAR maps (and the PDR/FAR
// values themselves) so the result is safe to read without holding s.mu.
// PDR/FAR contain no fields requiring copy beyond a struct-level copy
// (netip.Addr is a value type).
func copySession(sess *Session) *Session {
	cp := &Session{UPSEID: sess.UPSEID, CPSEID: sess.CPSEID, CPAddr: sess.CPAddr}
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
		ie.NewUPFunctionFeatures(ie.UPFunctionFeaturesFTUP),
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

	sess := &Session{CPSEID: cpFSEID.SEID, CPAddr: cpFSEID.IPv4, PDRs: make(map[uint16]*PDR), FARs: make(map[uint32]*FAR)}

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
		pdr.UEIP = addr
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
	}
	return far, nil
}

func (s *Server) handleSessionModification(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	req, err := message.ParseSessionModificationRequest(raw)
	if err != nil {
		s.log.Warn("PFCP: failed to parse Session Modification Request", "from", addr, "error", err)
		return
	}
	// The FAR mutation below must happen under s.mu, not just the session
	// lookup — applyUpdateFAR mutates *FAR fields in place, and those
	// fields can be read concurrently by anything holding a Session()
	// snapshot (e.g. Handle running for a different peer, or a diagnostics
	// caller). Do not unlock between lookup and mutation.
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
	for _, ufar := range req.UpdateFARs {
		if err := applyUpdateFAR(sess, ufar); err != nil {
			applyErr = err
			break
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
	}
	s.mu.Unlock()

	if applyErr != nil {
		s.log.Warn("PFCP: Session Modification — bad Update FAR", "from", addr, "cp_seid", cpSEID, "error", applyErr)
		resp, _ := message.MarshalSessionModificationResponse(req.SequenceNumber, cpSEID, ie.CauseMandatoryIEIncorrect)
		_ = conn.Reply(addr, resp)
		return
	}

	if s.compiler != nil {
		if err := s.compiler.UpdateSession(sessSnapshot); err != nil {
			s.log.Error("PFCP: dataplane compiler failed to update session", "up_seid", upSEID, "error", err)
		}
	}

	resp, err := message.MarshalSessionModificationResponse(req.SequenceNumber, cpSEID, ie.CauseRequestAccepted)
	if err != nil {
		s.log.Error("PFCP: failed to marshal Session Modification Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		s.log.Warn("PFCP: failed to send Session Modification Response", "to", addr, "error", err)
		return
	}
	s.log.Info("PFCP: session modified", "from", addr, "up_seid", upSEID, "update_fars", len(req.UpdateFARs))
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
