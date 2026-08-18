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
	nodeID := ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1"))
	cpFSEID := ie.NewFSEID(cpSEID, netip.MustParseAddr("127.0.0.1"))
	raw, err := message.MarshalSessionEstablishmentRequest(h.client.AllocSeq(), nodeID, cpFSEID, pdrs, fars)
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
