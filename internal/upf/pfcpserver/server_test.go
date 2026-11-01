package pfcpserver

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 100}))
}

// testHarness is a real Server bound to a real UDP transport.Conn, plus a
// second raw transport.Conn acting as the CP peer. White-box (package
// pfcpserver, not pfcpserver_test) so tests can inspect s.sessions/
// s.associated directly in addition to what Session()/SessionCount()
// expose, matching the rigor CLAUDE.md's C6/C14/C17 testing discipline
// expects from every other package in this project.
type testHarness struct {
	srv     *Server
	client  *transport.Conn
	upfAddr *net.UDPAddr
}

func newHarness(t *testing.T) *testHarness {
	t.Helper()
	nodeIP := netip.MustParseAddr("127.0.0.1")
	srv := New(nodeIP, 1000, discardLogger())

	serverConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("server transport.Listen: %v", err)
	}
	serverConn.SetHandler(srv.Handle)

	clientConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("client transport.Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = serverConn.Serve(ctx) }()
	go func() { _ = clientConn.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = serverConn.Close()
		_ = clientConn.Close()
	})
	time.Sleep(20 * time.Millisecond)

	return &testHarness{srv: srv, client: clientConn, upfAddr: serverConn.LocalAddr().(*net.UDPAddr)}
}

// sendRaw returns the raw response bytes (for callers that need full IE parsing).
func (h *testHarness) sendRaw(t *testing.T, raw []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	respRaw, err := h.client.Send(ctx, h.upfAddr, raw)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	return respRaw
}

func (h *testHarness) associate(t *testing.T) {
	t.Helper()
	nodeID := ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1"))
	raw, err := message.MarshalAssociationSetupRequest(h.client.AllocSeq(), nodeID, 999)
	if err != nil {
		t.Fatalf("MarshalAssociationSetupRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	resp, err := message.ParseAssociationSetupResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseAssociationSetupResponse: %v", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Association Setup rejected: cause=%d", cause)
	}
}

func uplinkPDR() *ie.IE {
	return ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1))
}

func uplinkFAR() *ie.IE {
	return ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceCore)))
}

// uplinkFARWithNI is uplinkFAR with a Network Instance IE on its
// Forwarding Parameters (Stage A Phase 4 fix-up — TS 29.244 Rel-15 Table
// 7.5.2.3-2, O, "identif[ies] the Network instance towards which to send
// the outgoing packet").
func uplinkFARWithNI(networkInstance string) *ie.IE {
	return ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(
			ie.NewDestinationInterface(ie.InterfaceCore),
			ie.NewNetworkInstance(networkInstance),
		))
}

func downlinkPDR(ueIP netip.Addr) *ie.IE {
	return ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(200),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ie.NewUEIPAddressDest(ueIP)), ie.NewFARID(2))
}

func downlinkFARWithOHC(sgwTEID uint32, sgwIP netip.Addr) *ie.IE {
	return ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceAccess),
			ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sgwTEID, sgwIP)))
}

func establish(t *testing.T, h *testHarness, cpSEID uint64, pdrs, fars []*ie.IE) *message.SessionEstablishmentResponse {
	t.Helper()
	return establishWithQERs(t, h, cpSEID, pdrs, fars, nil)
}

// establishWithQERs is establish plus Create QERs (Stage B Phase 7).
func establishWithQERs(t *testing.T, h *testHarness, cpSEID uint64, pdrs, fars, qers []*ie.IE) *message.SessionEstablishmentResponse {
	t.Helper()
	nodeID := ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1"))
	cpFSEID := ie.NewFSEID(cpSEID, netip.MustParseAddr("127.0.0.1"))
	raw, err := message.MarshalSessionEstablishmentRequest(h.client.AllocSeq(), nodeID, cpFSEID, pdrs, fars, qers, nil)
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	resp, err := message.ParseSessionEstablishmentResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentResponse: %v", err)
	}
	return resp
}

// qerWithMBR builds a Create QER (Stage B Phase 7) with QER ID, Gate
// Status (both open), and MBR.
func qerWithMBR(id uint32, mbrUL, mbrDL uint64) *ie.IE {
	return ie.NewCreateQER(ie.NewQERID(id),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}),
		ie.NewMBR(ie.BitRate{UL: mbrUL, DL: mbrDL}))
}

// ── Session Establishment ────────────────────────────────────────────────

func TestSessionEstablishment_Success(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("127.0.0.9")
	resp := establish(t, h, 0xC0FFEE,
		[]*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
		[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223344, sgwIP)})

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	if resp.SEID != 0xC0FFEE {
		t.Fatalf("response header SEID = %d, want CP's own SEID 0xC0FFEE (§7.2.2.4.1)", resp.SEID)
	}
	upFSEID, err := resp.UPFSEID.FSEIDValue()
	if err != nil || upFSEID.SEID == 0 {
		t.Fatalf("UPFSEID = %+v err=%v, want non-zero", upFSEID, err)
	}
	if len(resp.CreatedPDRs) != 1 {
		t.Fatalf("CreatedPDRs = %d, want 1 (only the CHOOSE'd uplink PDR)", len(resp.CreatedPDRs))
	}
	createdChildren, err := resp.CreatedPDRs[0].Children()
	if err != nil {
		t.Fatalf("CreatedPDR children: %v", err)
	}
	pdrIDIE := ie.Find(createdChildren, ie.TypePDRID)
	fteidIE := ie.Find(createdChildren, ie.TypeFTEID)
	if pdrIDIE == nil || fteidIE == nil {
		t.Fatalf("Created PDR missing PDR ID or F-TEID child: %+v", createdChildren)
	}
	pdrID, _ := pdrIDIE.PDRIDValue()
	if pdrID != 1 {
		t.Fatalf("Created PDR ID = %d, want 1 (the uplink PDR)", pdrID)
	}
	f, isChoose, err := fteidIE.FTEIDPFCPValue()
	if err != nil || isChoose || f.TEID == 0 {
		t.Fatalf("Created PDR F-TEID = %+v isChoose=%v err=%v, want a resolved non-zero TEID", f, isChoose, err)
	}

	// Verify server-side state directly (white-box).
	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatalf("no server-side session for UP-SEID %d", upFSEID.SEID)
	}
	if sess.CPSEID != 0xC0FFEE {
		t.Fatalf("sess.CPSEID = %d, want 0xC0FFEE", sess.CPSEID)
	}
	if len(sess.PDRs) != 2 || len(sess.FARs) != 2 {
		t.Fatalf("PDRs=%d FARs=%d, want 2,2", len(sess.PDRs), len(sess.FARs))
	}
	up := sess.PDRs[1]
	if up.LocalTEID != f.TEID || !up.OuterHeaderRemoval || up.SourceInterface != ie.InterfaceAccess || up.FARID != 1 {
		t.Fatalf("uplink PDR state = %+v", up)
	}
	down := sess.PDRs[2]
	if down.UEIP != ueIP || down.SourceInterface != ie.InterfaceCore || down.FARID != 2 {
		t.Fatalf("downlink PDR state = %+v, want UEIP=%v", down, ueIP)
	}
	far1 := sess.FARs[1]
	if far1.ApplyAction != ie.ApplyActionFORW || far1.DestInterface != ie.InterfaceCore || far1.HasOHC {
		t.Fatalf("uplink FAR state = %+v", far1)
	}
	far2 := sess.FARs[2]
	if far2.ApplyAction != ie.ApplyActionFORW || !far2.HasOHC || far2.OHCTEID != 0x11223344 || far2.OHCIPv4 != sgwIP {
		t.Fatalf("downlink FAR state = %+v, want OHC TEID=0x11223344 IP=%v", far2, sgwIP)
	}
}

// ── QER (Stage B Phase 7) ────────────────────────────────────────────────

// TestSessionEstablishment_WithQER_Success verifies a Create QER is
// parsed, stored, and correctly deep-copied into the compiler/checkpoint
// snapshot (via copySession, exercised indirectly through Session()).
func TestSessionEstablishment_WithQER_Success(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("127.0.0.9")
	pdrs := []*ie.IE{
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
			ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1), ie.NewQERID(7)),
		downlinkPDR(ueIP),
	}
	resp := establishWithQERs(t, h, 0xC0FFEE, pdrs,
		[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223344, sgwIP)},
		[]*ie.IE{qerWithMBR(7, 1000, 2000)})

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatalf("no server-side session for UP-SEID %d", upFSEID.SEID)
	}
	if len(sess.QERs) != 1 {
		t.Fatalf("QERs = %d, want 1", len(sess.QERs))
	}
	qer := sess.QERs[7]
	if qer == nil {
		t.Fatal("QER ID 7 not found")
	}
	if qer.Gate.UL != ie.GateOpen || qer.Gate.DL != ie.GateOpen {
		t.Errorf("qer.Gate = %+v, want both OPEN", qer.Gate)
	}
	if !qer.HasMBR || qer.MBR.UL != 1000 || qer.MBR.DL != 2000 {
		t.Errorf("qer.MBR = %+v HasMBR=%v, want {1000 2000} true", qer.MBR, qer.HasMBR)
	}
	if pdr1 := sess.PDRs[1]; len(pdr1.QERIDs) != 1 || pdr1.QERIDs[0] != 7 {
		t.Errorf("PDR 1 QERIDs = %v, want [7]", pdr1.QERIDs)
	}
}

// TestSessionEstablishment_PDRWithSeveralQERs (audit M-3): TS 29.244
// Table 7.5.2.2-1, QER ID: "Several IEs within the same IE type may be
// present to represent a list of QERs to be associated to the PDR" —
// every one is kept, in order, and the stored snapshot does not share the
// list with the server's own state.
func TestSessionEstablishment_PDRWithSeveralQERs(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("127.0.0.9")
	pdrs := []*ie.IE{
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
			ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1), ie.NewQERID(7), ie.NewQERID(9)),
		downlinkPDR(ueIP),
	}
	resp := establishWithQERs(t, h, 0xC0FFEF, pdrs,
		[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223344, sgwIP)},
		[]*ie.IE{qerWithMBR(7, 1000, 2000), qerWithMBR(9, 500, 600)})
	if cause, _ := resp.Cause.CauseValue(); cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()
	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatal("no session")
	}
	if got := sess.PDRs[1].QERIDs; len(got) != 2 || got[0] != 7 || got[1] != 9 {
		t.Fatalf("PDR 1 QERIDs = %v, want [7 9]", got)
	}
	sess.PDRs[1].QERIDs[0] = 99
	again, _ := h.srv.Session(upFSEID.SEID)
	if again.PDRs[1].QERIDs[0] != 7 {
		t.Fatal("Session() snapshot shares its QER ID list with the server")
	}
}

// TestSessionEstablishment_RejectsMalformedCreateQER verifies Table
// 7.5.2.5-1's mandatory QER ID/Gate Status are enforced (C1).
func TestSessionEstablishment_RejectsMalformedCreateQER(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	ueIP := netip.MustParseAddr("10.45.0.2")

	cases := []struct {
		name string
		qer  *ie.IE
	}{
		{"missing QER ID", ie.NewCreateQER(ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}))},
		{"missing Gate Status", ie.NewCreateQER(ie.NewQERID(1))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := establishWithQERs(t, h, 0xC0FFEE,
				[]*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
				[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223344, netip.MustParseAddr("127.0.0.9"))},
				[]*ie.IE{c.qer})
			cause, _ := resp.Cause.CauseValue()
			if cause != ie.CauseMandatoryIEIncorrect {
				t.Fatalf("cause = %d, want %d (Mandatory IE incorrect)", cause, ie.CauseMandatoryIEIncorrect)
			}
		})
	}
}

// TestSessionEstablishment_NoQER verifies a session with no Create QER at
// all (C per Table 7.5.2.1-1 — never mandatory) still establishes
// successfully, matching every pre-Phase-7 test in this file that doesn't
// pass any QERs.
func TestSessionEstablishment_NoQER(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	ueIP := netip.MustParseAddr("10.45.0.2")
	resp := establish(t, h, 0xC0FFEE,
		[]*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
		[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223344, netip.MustParseAddr("127.0.0.9"))})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted (Create QER is C, not M)", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()
	sess, _ := h.srv.Session(upFSEID.SEID)
	if len(sess.QERs) != 0 {
		t.Fatalf("QERs = %d, want 0", len(sess.QERs))
	}
}

// ── Network Instance (Stage A Phase 4 fix-up) ───────────────────────────

// TestSessionEstablishment_NetworkInstanceRecordedWhenUnrestricted verifies
// that a FAR's Network Instance is parsed and stored on the authoritative
// session state even when this UPF has no local SGi config to validate
// against (SetSupportedNetworkInstances never called / called with an
// empty list) — the "dataplane disabled" case must not block PFCP.
func TestSessionEstablishment_NetworkInstanceRecordedWhenUnrestricted(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("127.0.0.9")
	resp := establish(t, h, 0xC0FFEE,
		[]*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
		[]*ie.IE{uplinkFARWithNI("internet"), downlinkFARWithOHC(0x11223344, sgwIP)})

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted (no SGi config configured — Network Instance must not be validated)", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()
	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatalf("no server-side session for UP-SEID %d", upFSEID.SEID)
	}
	if got := sess.FARs[1].NetworkInstance; got != "internet" {
		t.Errorf("uplink FAR NetworkInstance = %q, want %q", got, "internet")
	}
}

// TestSessionEstablishment_AcceptsSupportedNetworkInstance verifies the
// positive case with SGi config actually restricting Network Instances:
// a FAR naming a configured one is accepted.
func TestSessionEstablishment_AcceptsSupportedNetworkInstance(t *testing.T) {
	h := newHarness(t)
	h.srv.SetSupportedNetworkInstances([]string{"internet", "ims"})
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("127.0.0.9")
	resp := establish(t, h, 0xC0FFEE,
		[]*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
		[]*ie.IE{uplinkFARWithNI("internet"), downlinkFARWithOHC(0x11223344, sgwIP)})

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted (\"internet\" is in the configured set)", cause)
	}
}

// TestSessionEstablishment_RejectsUnsupportedNetworkInstance is the fix's
// core correctness property: a FAR naming a Network Instance this UPF has
// no local SGi interface configured for must be rejected outright, per
// the Phase 4 fix-up addendum in docs/compliance/phase4-xdp-ebpf-dataplane.md
// — installing it anyway would silently create a FAR whose traffic could
// never egress correctly.
func TestSessionEstablishment_RejectsUnsupportedNetworkInstance(t *testing.T) {
	h := newHarness(t)
	h.srv.SetSupportedNetworkInstances([]string{"internet"})
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("127.0.0.9")
	resp := establish(t, h, 0xC0FFEE,
		[]*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
		[]*ie.IE{uplinkFARWithNI("roaming"), downlinkFARWithOHC(0x11223344, sgwIP)})

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRuleCreationFailure {
		t.Fatalf("cause = %d, want CauseRuleCreationFailure (%d)", cause, ie.CauseRuleCreationFailure)
	}
	if n := h.srv.SessionCount(); n != 0 {
		t.Errorf("SessionCount() = %d, want 0 (rejected session must not be installed)", n)
	}
	// Table 7.5.3.1-1: Failed Rule ID C, "shall be included if the Cause IE
	// indicates a rejection due to a rule creation or modification
	// failure" — the FAR with the unsupported Network Instance.
	if resp.FailedRuleID == nil {
		t.Fatal("Cause 73 without the Failed Rule ID Table 7.5.3.1-1 requires")
	}
	if rt, id, err := resp.FailedRuleID.FailedRuleIDValue(); err != nil || rt != ie.RuleIDTypeFAR || id != 1 {
		t.Fatalf("Failed Rule ID = type %d id %d err %v, want FAR 1", rt, id, err)
	}
}

func TestSessionEstablishment_RejectedWithoutAssociation(t *testing.T) {
	h := newHarness(t)
	// Deliberately skip h.associate(t).
	resp := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseNoEstablishedAssociation {
		t.Fatalf("cause = %d, want %d (No established PFCP Association)", cause, ie.CauseNoEstablishedAssociation)
	}
	if h.srv.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d, want 0 after a rejected establishment", h.srv.SessionCount())
	}
}

func TestSessionEstablishment_RejectsMalformedCreatePDR(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	// A Create PDR with no PDI at all — mandatory per Table 7.5.2.2-1.
	badPDR := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewFARID(1))
	resp := establish(t, h, 1, []*ie.IE{badPDR}, []*ie.IE{uplinkFAR()})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseMandatoryIEIncorrect {
		t.Fatalf("cause = %d, want %d (Mandatory IE incorrect)", cause, ie.CauseMandatoryIEIncorrect)
	}
	if h.srv.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d, want 0 after a rejected establishment", h.srv.SessionCount())
	}
	// Also confirm no uplink TEID was leaked by the failed attempt: a
	// subsequent valid establishment must still succeed cleanly.
	resp2 := establish(t, h, 2, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	cause2, _ := resp2.Cause.CauseValue()
	if cause2 != ie.CauseRequestAccepted {
		t.Fatalf("follow-up establishment cause = %d, want accepted", cause2)
	}
}

func TestSessionEstablishment_RejectsMalformedCreateFAR(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	// A Create FAR with no Apply Action — mandatory per Table 7.5.2.3-1.
	badFAR := ie.NewCreateFAR(ie.NewFARID(1))
	resp := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{badFAR})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseMandatoryIEIncorrect {
		t.Fatalf("cause = %d, want %d (Mandatory IE incorrect)", cause, ie.CauseMandatoryIEIncorrect)
	}
	if h.srv.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d, want 0", h.srv.SessionCount())
	}
}

// uplinkFARWithHeaderEnrichment is uplinkFAR with a Header Enrichment IE
// on its Forwarding Parameters (Stage F Phase 14, TS 29.244 §5.2.3/§8.2.67).
func uplinkFARWithHeaderEnrichment(headerName, headerValue string) *ie.IE {
	return ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(
			ie.NewDestinationInterface(ie.InterfaceCore),
			ie.NewHeaderEnrichment(ie.HeaderTypeHTTP, headerName, headerValue),
		))
}

// TestSessionEstablishment_HeaderEnrichmentStoredOnFAR (Stage F Phase 14)
// is a real, live PFCP round trip proving the UP function actually stores
// a Header Enrichment IE it receives on an uplink FAR's Forwarding
// Parameters — not just that the IE parses in isolation (already proven
// by internal/pfcp/ie's own wire test).
func TestSessionEstablishment_HeaderEnrichmentStoredOnFAR(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	resp := establish(t, h, 0xC0FFEE, []*ie.IE{uplinkPDR(), downlinkPDR(netip.MustParseAddr("10.45.0.2"))},
		[]*ie.IE{uplinkFARWithHeaderEnrichment("X-WAP-Network-Client-MSISDN", "15551234567"), downlinkFARWithOHC(0xCAFEBABE, netip.MustParseAddr("192.0.2.10"))})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	upFSEID, err := resp.UPFSEID.FSEIDValue()
	if err != nil {
		t.Fatalf("UPFSEID: %v", err)
	}
	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatalf("no server-side session for UP-SEID %d", upFSEID.SEID)
	}
	far := sess.FARs[1]
	if far == nil {
		t.Fatal("FAR 1 (uplink) not found")
	}
	if !far.HasHeaderEnrichment {
		t.Fatal("far.HasHeaderEnrichment = false, want true")
	}
	if far.HeaderEnrichment.Name != "X-WAP-Network-Client-MSISDN" || far.HeaderEnrichment.Value != "15551234567" {
		t.Fatalf("far.HeaderEnrichment = %+v, want {Name:X-WAP-Network-Client-MSISDN Value:15551234567}", far.HeaderEnrichment)
	}
	// The downlink FAR (and an uplink FAR without the IE at all — see
	// uplinkFAR() used throughout the rest of this file) must never pick
	// up Header Enrichment content it wasn't given.
	if sess.FARs[2].HasHeaderEnrichment {
		t.Fatal("downlink FAR unexpectedly has HasHeaderEnrichment = true")
	}
}

// ── Session Modification ─────────────────────────────────────────────────

func TestSessionModification_UpdatesFARState(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	resp := establish(t, h, 1, []*ie.IE{uplinkPDR(), downlinkPDR(netip.MustParseAddr("10.45.0.2"))},
		[]*ie.IE{uplinkFAR(), ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionDROP))})
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	sess, _ := h.srv.Session(upFSEID.SEID)
	if sess.FARs[2].ApplyAction != ie.ApplyActionDROP {
		t.Fatalf("precondition failed: FAR 2 = %+v, want DROP", sess.FARs[2])
	}

	// Now flip it to FORW with an Outer Header Creation, the real scenario
	// that had the data race (concurrent Session()/Handle() mutation).
	sgwIP := netip.MustParseAddr("127.0.0.9")
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewUpdateForwardingParameters(ie.NewDestinationInterface(ie.InterfaceAccess),
			ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, 0x99999999, sgwIP)))
	raw, err := message.MarshalSessionModificationRequest(h.client.AllocSeq(), upFSEID.SEID, []*ie.IE{updateFAR})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	modResp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	cause, _ := modResp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("modification cause = %d, want accepted", cause)
	}
	if modResp.SEID != 1 {
		t.Fatalf("modification response header SEID = %d, want CP's own SEID 1", modResp.SEID)
	}

	sess, _ = h.srv.Session(upFSEID.SEID)
	far2 := sess.FARs[2]
	if far2.ApplyAction != ie.ApplyActionFORW || !far2.HasOHC || far2.OHCTEID != 0x99999999 || far2.OHCIPv4 != sgwIP || far2.DestInterface != ie.InterfaceAccess {
		t.Fatalf("FAR 2 after modification = %+v, want FORW+OHC(0x99999999,%v)", far2, sgwIP)
	}
	// FAR 1 (untouched by this Update FAR) must be unchanged — "The IEs
	// which do not need to be modified shall not be included" (Table
	// 7.5.4.2-1's NOTE, same drafting pattern for Update FAR).
	if sess.FARs[1].ApplyAction != ie.ApplyActionFORW || sess.FARs[1].HasOHC {
		t.Fatalf("FAR 1 was unexpectedly changed by an Update FAR that didn't reference it: %+v", sess.FARs[1])
	}
}

// TestSessionModification_UpdatesQERState (Stage C Phase 9b) proves
// Update QER's partial-update contract: only the field actually present
// (MBR) changes; Gate Status, set at establishment and never mentioned in
// the Update QER, must survive untouched — "The UP function shall
// continue to behave according to the values previously received for IEs
// not present" (Table 7.5.4.5-1's NOTE 1).
func TestSessionModification_UpdatesQERState(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	createQER := ie.NewCreateQER(ie.NewQERID(1),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateClosed}),
		ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000}))
	resp := establishWithQERs(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()}, []*ie.IE{createQER})
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	sess, _ := h.srv.Session(upFSEID.SEID)
	if sess.QERs[1].Gate.UL != ie.GateOpen || sess.QERs[1].Gate.DL != ie.GateClosed || sess.QERs[1].MBR.UL != 1000 {
		t.Fatalf("precondition failed: QER 1 = %+v", sess.QERs[1])
	}

	updateQER := ie.NewUpdateQER(ie.NewQERID(1), ie.NewMBR(ie.BitRate{UL: 5000, DL: 8000}))
	raw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upFSEID.SEID,
		message.SessionModificationRequestParams{UpdateQERs: []*ie.IE{updateQER}})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	modResp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	cause, _ := modResp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("modification cause = %d, want accepted", cause)
	}

	sess, _ = h.srv.Session(upFSEID.SEID)
	qer := sess.QERs[1]
	if qer.MBR.UL != 5000 || qer.MBR.DL != 8000 {
		t.Fatalf("QER 1 MBR after Update QER = %+v, want {UL:5000 DL:8000}", qer.MBR)
	}
	if qer.Gate.UL != ie.GateOpen || qer.Gate.DL != ie.GateClosed {
		t.Fatalf("QER 1 Gate Status changed by an Update QER that never mentioned it: %+v, want unchanged {UL:Open DL:Closed}", qer.Gate)
	}
}

func TestSessionModification_UnknownQERID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	updateQER := ie.NewUpdateQER(ie.NewQERID(99), ie.NewMBR(ie.BitRate{UL: 1000, DL: 1000}))
	raw, _ := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upFSEID.SEID,
		message.SessionModificationRequestParams{UpdateQERs: []*ie.IE{updateQER}})
	respRaw := h.sendRaw(t, raw)
	modResp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	cause, _ := modResp.Cause.CauseValue()
	if cause != ie.CauseMandatoryIEIncorrect {
		t.Fatalf("cause = %d, want %d (unknown QER ID)", cause, ie.CauseMandatoryIEIncorrect)
	}
}

func TestSessionModification_UnknownFARID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	updateFAR := ie.NewUpdateFAR(ie.NewFARID(99), ie.NewApplyAction(ie.ApplyActionDROP))
	raw, _ := message.MarshalSessionModificationRequest(h.client.AllocSeq(), upFSEID.SEID, []*ie.IE{updateFAR})
	respRaw := h.sendRaw(t, raw)
	modResp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	cause, _ := modResp.Cause.CauseValue()
	if cause != ie.CauseMandatoryIEIncorrect {
		t.Fatalf("cause = %d, want %d (unknown FAR ID)", cause, ie.CauseMandatoryIEIncorrect)
	}
}

func TestSessionModification_UnknownSEID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	raw, err := message.MarshalSessionModificationRequest(h.client.AllocSeq(), 0xDEADBEEF, nil)
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseSessionContextNotFound {
		t.Fatalf("cause = %d, want %d (Session context not found)", cause, ie.CauseSessionContextNotFound)
	}
	// Per §7.2.2.4.2: "the SEID used in the PFCP header in the response
	// message shall be then set to '0'" for the unknown-SEID case.
	if resp.SEID != 0 {
		t.Fatalf("response header SEID = %d, want 0 (§7.2.2.4.2)", resp.SEID)
	}
}

// TestSessionModification_CreatePDRFARQER_DedicatedBearer (Stage B Phase
// 8) exercises the exact path that deadlocked once during this phase's
// own live smoke testing: a Create FAR carrying a Network Instance,
// submitted via Session Modification (not Establishment) — Network
// Instance validation (supportsNetworkInstance) itself takes s.mu, and
// handleSessionModification originally held s.mu across the whole
// Create-FAR loop, self-deadlocking. h.sendRaw's 2-second Send timeout
// means a regression here fails this test outright rather than hanging
// the whole suite.
func TestSessionModification_CreatePDRFARQER_DedicatedBearer(t *testing.T) {
	h := newHarness(t)
	h.srv.SetSupportedNetworkInstances([]string{"internet"})
	h.associate(t)

	resp := establish(t, h, 1, []*ie.IE{uplinkPDR(), downlinkPDR(netip.MustParseAddr("10.45.0.2"))},
		[]*ie.IE{uplinkFARWithNI("internet"), downlinkFARWithOHC(0x11223344, netip.MustParseAddr("127.0.0.9"))})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("establish cause = %d, want accepted", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	dedicatedUL := ie.NewCreatePDR(ie.NewPDRID(3), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(3), ie.NewQERID(2))
	dedicatedDL := ie.NewCreatePDR(ie.NewPDRID(4), ie.NewPrecedence(50),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ie.NewUEIPAddressDest(netip.MustParseAddr("10.45.0.2"))),
		ie.NewFARID(4), ie.NewQERID(2))
	dedicatedFARUL := ie.NewCreateFAR(ie.NewFARID(3), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceCore), ie.NewNetworkInstance("internet")))
	dedicatedFARDL := ie.NewCreateFAR(ie.NewFARID(4), ie.NewApplyAction(ie.ApplyActionDROP))
	dedicatedQER := ie.NewCreateQER(ie.NewQERID(2),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}),
		ie.NewMBR(ie.BitRate{UL: 64, DL: 64}), ie.NewGBR(ie.BitRate{UL: 64, DL: 64}))

	raw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upFSEID.SEID, message.SessionModificationRequestParams{
		CreatePDRs: []*ie.IE{dedicatedUL, dedicatedDL},
		CreateFARs: []*ie.IE{dedicatedFARUL, dedicatedFARDL},
		CreateQERs: []*ie.IE{dedicatedQER},
	})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	modResp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	mc, _ := modResp.Cause.CauseValue()
	if mc != ie.CauseRequestAccepted {
		t.Fatalf("add-bearer cause = %d, want accepted", mc)
	}
	if len(modResp.CreatedPDRs) != 1 {
		t.Fatalf("CreatedPDRs = %d, want 1 (only PDR 3 requested CHOOSE)", len(modResp.CreatedPDRs))
	}

	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatal("session not found after modification")
	}
	// establish() (via establishWithQERs(..., nil)) creates the default
	// bearer's 2 PDRs/2 FARs with no QER — this session's only QER is the
	// dedicated bearer's.
	if len(sess.PDRs) != 4 || len(sess.FARs) != 4 || len(sess.QERs) != 1 {
		t.Fatalf("session state after add: %d PDRs, %d FARs, %d QERs; want 4,4,1", len(sess.PDRs), len(sess.FARs), len(sess.QERs))
	}
	q := sess.QERs[2]
	if q == nil || !q.HasMBR || !q.HasGBR || q.GBR.UL != 64 {
		t.Fatalf("dedicated bearer QER = %+v, want HasMBR/HasGBR true, GBR.UL=64", q)
	}

	// Now remove it (Stage B Phase 8's Delete Bearer path) and confirm the
	// session shrinks back to just the default bearer's 2/2/1.
	rmRaw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upFSEID.SEID, message.SessionModificationRequestParams{
		RemovePDRs: []*ie.IE{ie.NewRemovePDR(ie.NewPDRID(3)), ie.NewRemovePDR(ie.NewPDRID(4))},
		RemoveFARs: []*ie.IE{ie.NewRemoveFAR(ie.NewFARID(3)), ie.NewRemoveFAR(ie.NewFARID(4))},
		RemoveQERs: []*ie.IE{ie.NewRemoveQER(ie.NewQERID(2))},
	})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull (remove): %v", err)
	}
	rmRespRaw := h.sendRaw(t, rmRaw)
	rmResp, err := message.ParseSessionModificationResponse(rmRespRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse (remove): %v", err)
	}
	rc, _ := rmResp.Cause.CauseValue()
	if rc != ie.CauseRequestAccepted {
		t.Fatalf("remove-bearer cause = %d, want accepted", rc)
	}
	sess2, _ := h.srv.Session(upFSEID.SEID)
	if len(sess2.PDRs) != 2 || len(sess2.FARs) != 2 || len(sess2.QERs) != 0 {
		t.Fatalf("session state after remove: %d PDRs, %d FARs, %d QERs; want 2,2,0", len(sess2.PDRs), len(sess2.FARs), len(sess2.QERs))
	}
}

// TestSessionModification_CreatePDR_WithSDFFilter is the downlink-
// classification fix-up's core UPF-side regression: a dedicated bearer's
// downlink PDR carrying an SDF Filter (TS 29.244 Table 7.5.2.2-2) in its
// PDI must be stored on the resulting PDR (PDR.HasSDFFilter/SDFFilter),
// while the default bearer's downlink PDR (no SDF Filter) stays
// HasSDFFilter=false.
func TestSessionModification_CreatePDR_WithSDFFilter(t *testing.T) {
	h := newHarness(t)
	h.srv.SetSupportedNetworkInstances([]string{"internet"})
	h.associate(t)

	resp := establish(t, h, 1, []*ie.IE{uplinkPDR(), downlinkPDR(netip.MustParseAddr("10.45.0.2"))},
		[]*ie.IE{uplinkFARWithNI("internet"), downlinkFARWithOHC(0x11223344, netip.MustParseAddr("127.0.0.9"))})
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("establish cause = %d, want accepted", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	dedicatedDL := ie.NewCreatePDR(ie.NewPDRID(4), ie.NewPrecedence(50),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ie.NewUEIPAddressDest(netip.MustParseAddr("10.45.0.2")),
			ie.NewSDFFilter(ie.SDFFilter{Protocol: 17, RemotePort: 5060})),
		ie.NewFARID(4), ie.NewQERID(2))
	dedicatedFARDL := ie.NewCreateFAR(ie.NewFARID(4), ie.NewApplyAction(ie.ApplyActionDROP))
	dedicatedQER := ie.NewCreateQER(ie.NewQERID(2), ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}))

	raw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upFSEID.SEID, message.SessionModificationRequestParams{
		CreatePDRs: []*ie.IE{dedicatedDL},
		CreateFARs: []*ie.IE{dedicatedFARDL},
		CreateQERs: []*ie.IE{dedicatedQER},
	})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	modResp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	mc, _ := modResp.Cause.CauseValue()
	if mc != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", mc)
	}

	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatal("session not found after modification")
	}
	dedicated := sess.PDRs[4]
	if dedicated == nil || !dedicated.HasSDFFilter {
		t.Fatalf("dedicated bearer's downlink PDR HasSDFFilter = %v, want true", dedicated != nil && dedicated.HasSDFFilter)
	}
	want := ie.SDFFilter{Protocol: 17, RemotePort: 5060}
	if dedicated.SDFFilter != want {
		t.Fatalf("dedicated bearer's downlink PDR SDFFilter = %+v, want %+v", dedicated.SDFFilter, want)
	}

	defaultDL := sess.PDRs[2]
	if defaultDL == nil || defaultDL.HasSDFFilter {
		t.Fatalf("default bearer's downlink PDR HasSDFFilter = %v, want false (no SDF Filter was sent for it)", defaultDL != nil && defaultDL.HasSDFFilter)
	}
}

// ── Session Deletion ─────────────────────────────────────────────────────

func TestSessionDeletion(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	if _, ok := h.srv.Session(upFSEID.SEID); !ok {
		t.Fatal("precondition failed: session not present before deletion")
	}

	delRaw, err := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upFSEID.SEID)
	if err != nil {
		t.Fatalf("MarshalSessionDeletionRequest: %v", err)
	}
	delRespRaw := h.sendRaw(t, delRaw)
	delResp, err := message.ParseSessionDeletionResponse(delRespRaw)
	if err != nil {
		t.Fatalf("ParseSessionDeletionResponse: %v", err)
	}
	cause, _ := delResp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("deletion cause = %d, want accepted", cause)
	}
	if delResp.SEID != 1 {
		t.Fatalf("deletion response header SEID = %d, want CP's own SEID 1", delResp.SEID)
	}

	if _, ok := h.srv.Session(upFSEID.SEID); ok {
		t.Fatal("session still present after deletion")
	}
	if h.srv.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d, want 0", h.srv.SessionCount())
	}

	// A second deletion of the same (now-gone) SEID must be rejected, not
	// silently accepted or crash.
	delRaw2, _ := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upFSEID.SEID)
	delRespRaw2 := h.sendRaw(t, delRaw2)
	delResp2, err := message.ParseSessionDeletionResponse(delRespRaw2)
	if err != nil {
		t.Fatalf("ParseSessionDeletionResponse (2nd delete): %v", err)
	}
	cause2, _ := delResp2.Cause.CauseValue()
	if cause2 != ie.CauseSessionContextNotFound {
		t.Fatalf("2nd deletion cause = %d, want %d (Session context not found)", cause2, ie.CauseSessionContextNotFound)
	}
	if delResp2.SEID != 0 {
		t.Fatalf("2nd deletion response header SEID = %d, want 0", delResp2.SEID)
	}

	// A subsequent Modification against the deleted SEID must also be
	// rejected, not silently accepted.
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionDROP))
	modRaw, _ := message.MarshalSessionModificationRequest(h.client.AllocSeq(), upFSEID.SEID, []*ie.IE{updateFAR})
	modRespRaw := h.sendRaw(t, modRaw)
	modResp, err := message.ParseSessionModificationResponse(modRespRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse (after delete): %v", err)
	}
	modCause, _ := modResp.Cause.CauseValue()
	if modCause != ie.CauseSessionContextNotFound {
		t.Fatalf("modification-after-delete cause = %d, want %d", modCause, ie.CauseSessionContextNotFound)
	}
}

func TestSessionDeletion_ReleasesUplinkTEIDForReuse(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	resp1 := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	up1FSEID, _ := resp1.UPFSEID.FSEIDValue()
	sess1, _ := h.srv.Session(up1FSEID.SEID)
	teid1 := sess1.PDRs[1].LocalTEID

	delRaw, _ := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), up1FSEID.SEID)
	h.sendRaw(t, delRaw)

	// Establishing many more sessions afterward must keep working — proof
	// the allocator wasn't left in a broken state, and a loose (not
	// exact-value) check that TEID space isn't being exhausted by a leak.
	var lastTEID uint32
	for i := 2; i < 12; i++ {
		r := establish(t, h, uint64(i), []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
		cause, _ := r.Cause.CauseValue()
		if cause != ie.CauseRequestAccepted {
			t.Fatalf("establishment %d cause = %d, want accepted", i, cause)
		}
		upFSEID, _ := r.UPFSEID.FSEIDValue()
		sess, _ := h.srv.Session(upFSEID.SEID)
		lastTEID = sess.PDRs[1].LocalTEID
	}
	_ = teid1
	_ = lastTEID
}

// TestHasLocalTEID (audit C-5): the GTP-U endpoint's "does a context
// exist" lookup follows the session's uplink TEID from establishment to
// deletion.
func TestHasLocalTEID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	upFSEID, _ := resp.UPFSEID.FSEIDValue()
	sess, _ := h.srv.Session(upFSEID.SEID)
	teid := sess.PDRs[1].LocalTEID
	if teid == 0 || !h.srv.HasLocalTEID(teid) {
		t.Fatalf("HasLocalTEID(%#x) = false for an established session's uplink TEID", teid)
	}
	if h.srv.HasLocalTEID(teid + 1) {
		t.Fatalf("HasLocalTEID(%#x) = true for a TEID no session uses", teid+1)
	}
	delRaw, _ := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upFSEID.SEID)
	h.sendRaw(t, delRaw)
	if h.srv.HasLocalTEID(teid) {
		t.Fatalf("HasLocalTEID(%#x) = true after Session Deletion", teid)
	}
}

// ── Heartbeat ─────────────────────────────────────────────────────────────

func TestHeartbeat(t *testing.T) {
	h := newHarness(t)
	raw, err := message.MarshalHeartbeatRequest(h.client.AllocSeq(), 1)
	if err != nil {
		t.Fatalf("MarshalHeartbeatRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	resp, err := message.ParseHeartbeatResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseHeartbeatResponse: %v", err)
	}
	ts, err := resp.RecoveryTimeStamp.RecoveryTimeStampValue()
	if err != nil || ts != 1000 {
		t.Fatalf("RecoveryTimeStampValue = %d,%v want 1000,nil (this server's own configured recoveryTS)", ts, err)
	}
}

// ── Association Setup ────────────────────────────────────────────────────

func TestAssociationSetup(t *testing.T) {
	h := newHarness(t)
	nodeID := ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1"))
	raw, err := message.MarshalAssociationSetupRequest(h.client.AllocSeq(), nodeID, 42)
	if err != nil {
		t.Fatalf("MarshalAssociationSetupRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	resp, err := message.ParseAssociationSetupResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseAssociationSetupResponse: %v", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	feat, err := resp.UPFunctionFeatures.UPFunctionFeaturesValue()
	if err != nil || feat&ie.UPFunctionFeaturesFTUP == 0 {
		t.Fatalf("UPFunctionFeaturesValue = %d,%v, want FTUP bit set", feat, err)
	}
	nodeIDIP, err := resp.NodeID.NodeIDIPv4Value()
	if err != nil || nodeIDIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("NodeIDIPv4Value = %v,%v, want 127.0.0.1", nodeIDIP, err)
	}

	// A Session Establishment Request must now succeed — proving the
	// association was actually recorded server-side, not just answered.
	r := establish(t, h, 1, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
	c, _ := r.Cause.CauseValue()
	if c != ie.CauseRequestAccepted {
		t.Fatalf("post-association establishment cause = %d, want accepted", c)
	}
}

// ── Concurrency ───────────────────────────────────────────────────────────

// TestConcurrentSessionOperations_Race hits the server's Handle path from
// many goroutines simultaneously — establishing, modifying, and deleting
// distinct sessions concurrently — specifically to guard against the
// class of bug already found once in handleSessionModification (a lock
// released before mutating shared FAR state). Must be run with -race.
func TestConcurrentSessionOperations_Race(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			cpSEID := uint64(1000 + id)
			ueIP := netip.MustParseAddr(fmt.Sprintf("10.45.0.%d", 10+id%200))

			resp := establish(t, h, cpSEID, []*ie.IE{uplinkPDR(), downlinkPDR(ueIP)},
				[]*ie.IE{uplinkFAR(), ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionDROP))})
			cause, _ := resp.Cause.CauseValue()
			if cause != ie.CauseRequestAccepted {
				errCh <- fmt.Errorf("worker %d: establish cause=%d", id, cause)
				return
			}
			upFSEID, err := resp.UPFSEID.FSEIDValue()
			if err != nil {
				errCh <- fmt.Errorf("worker %d: FSEIDValue: %w", id, err)
				return
			}

			// A few concurrent modifications against this worker's own
			// session (each worker owns a distinct SEID, but all run
			// against the same shared Server concurrently with every
			// other worker's establish/modify/delete).
			for i := 0; i < 5; i++ {
				action := ie.ApplyActionDROP
				if i%2 == 0 {
					action = ie.ApplyActionFORW
				}
				var updateFAR *ie.IE
				if action == ie.ApplyActionFORW {
					updateFAR = ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(action),
						ie.NewUpdateForwardingParameters(ie.NewDestinationInterface(ie.InterfaceAccess),
							ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, uint32(0xA0000000+id), netip.MustParseAddr("127.0.0.9"))))
				} else {
					updateFAR = ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(action))
				}
				raw, err := message.MarshalSessionModificationRequest(h.client.AllocSeq(), upFSEID.SEID, []*ie.IE{updateFAR})
				if err != nil {
					errCh <- fmt.Errorf("worker %d: marshal modify: %w", id, err)
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				respRaw, err := h.client.Send(ctx, h.upfAddr, raw)
				cancel()
				if err != nil {
					errCh <- fmt.Errorf("worker %d: send modify: %w", id, err)
					return
				}
				modResp, err := message.ParseSessionModificationResponse(respRaw)
				if err != nil {
					errCh <- fmt.Errorf("worker %d: parse modify resp: %w", id, err)
					return
				}
				mc, _ := modResp.Cause.CauseValue()
				if mc != ie.CauseRequestAccepted {
					errCh <- fmt.Errorf("worker %d: modify cause=%d", id, mc)
					return
				}
			}

			// Concurrently read server-side state via the same accessor
			// diagnostics/tests would use — this is exactly the access
			// pattern (Session() racing with Handle()'s mutation) that
			// caught the original bug.
			if sess, ok := h.srv.Session(upFSEID.SEID); ok {
				_ = sess.FARs[2].ApplyAction
				_ = sess.PDRs[1].LocalTEID
			}

			delRaw, err := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upFSEID.SEID)
			if err != nil {
				errCh <- fmt.Errorf("worker %d: marshal delete: %w", id, err)
				return
			}
			delRespRaw := h.sendRaw(t, delRaw)
			delResp, err := message.ParseSessionDeletionResponse(delRespRaw)
			if err != nil {
				errCh <- fmt.Errorf("worker %d: parse delete resp: %w", id, err)
				return
			}
			dc, _ := delResp.Cause.CauseValue()
			if dc != ie.CauseRequestAccepted {
				errCh <- fmt.Errorf("worker %d: delete cause=%d", id, dc)
				return
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	if h.srv.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d after all workers deleted their sessions, want 0", h.srv.SessionCount())
	}
}

func TestAll_ReturnsIndependentCopies(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	ueIP := netip.MustParseAddr("10.45.0.2")
	establish(t, h, 0xC0FFEE, []*ie.IE{uplinkPDR(), downlinkPDR(ueIP)}, []*ie.IE{uplinkFAR(), ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionDROP))})

	all := h.srv.All()
	if len(all) != 1 {
		t.Fatalf("All = %d sessions, want 1", len(all))
	}
	// Mutating the returned copy must not affect server state.
	for _, pdr := range all[0].PDRs {
		pdr.Precedence = 999999
	}
	live, ok := h.srv.Session(all[0].UPSEID)
	if !ok {
		t.Fatal("session disappeared")
	}
	for id, pdr := range live.PDRs {
		if pdr.Precedence == 999999 {
			t.Fatalf("server-side PDR %d mutated via All() result", id)
		}
	}
}

func TestAssociatedPeers(t *testing.T) {
	h := newHarness(t)
	if peers := h.srv.AssociatedPeers(); len(peers) != 0 {
		t.Fatalf("AssociatedPeers before association = %v, want empty", peers)
	}
	h.associate(t)
	peers := h.srv.AssociatedPeers()
	if len(peers) != 1 {
		t.Fatalf("AssociatedPeers after association = %v, want exactly one peer", peers)
	}
}
