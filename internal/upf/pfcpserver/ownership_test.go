package pfcpserver

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
)

// otherPeer is a second CP-side PFCP endpoint, on its own UDP socket,
// talking to the same harness UPF.
type otherPeer struct {
	conn *transport.Conn
	h    *testHarness
}

func newOtherPeer(t *testing.T, h *testHarness) *otherPeer {
	t.Helper()
	c, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("transport.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = c.Close() })
	time.Sleep(20 * time.Millisecond)
	return &otherPeer{conn: c, h: h}
}

func (p *otherPeer) send(t *testing.T, raw []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := p.conn.Send(ctx, p.h.upfAddr, raw)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	return resp
}

// associate sets up the other CP function's own association. It has its
// own Node ID: an Association Setup Request with the harness's Node ID
// would replace the harness's association and delete its sessions (TS
// 29.244 Table 7.4.4.1-1 NOTE, audit H-1).
func (p *otherPeer) associate(t *testing.T) {
	t.Helper()
	raw, _ := message.MarshalAssociationSetupRequest(p.conn.AllocSeq(), ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.3")), 999)
	resp, err := message.ParseAssociationSetupResponse(p.send(t, raw))
	if err != nil {
		t.Fatalf("ParseAssociationSetupResponse: %v", err)
	}
	if cause, _ := resp.Cause.CauseValue(); cause != ie.CauseRequestAccepted {
		t.Fatalf("association cause = %d", cause)
	}
}

func (p *otherPeer) modify(t *testing.T, upSEID uint64) *message.SessionModificationResponse {
	t.Helper()
	raw, _ := message.MarshalSessionModificationRequestFull(p.conn.AllocSeq(), upSEID, message.SessionModificationRequestParams{
		UpdateFARs: []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionDROP))},
	})
	resp, err := message.ParseSessionModificationResponse(p.send(t, raw))
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	return resp
}

func (p *otherPeer) delete(t *testing.T, upSEID uint64) *message.SessionDeletionResponse {
	t.Helper()
	raw, _ := message.MarshalSessionDeletionRequest(p.conn.AllocSeq(), upSEID)
	resp, err := message.ParseSessionDeletionResponse(p.send(t, raw))
	if err != nil {
		t.Fatalf("ParseSessionDeletionResponse: %v", err)
	}
	return resp
}

// ownedSession establishes a session from the harness's own (associated)
// CP peer and returns its UP-SEID.
func ownedSession(t *testing.T, h *testHarness) uint64 {
	t.Helper()
	h.associate(t)
	resp := establishDefault(t, h)
	up, err := resp.UPFSEID.FSEIDValue()
	if err != nil {
		t.Fatalf("UP F-SEID: %v", err)
	}
	return up.SEID
}

func assertUntouched(t *testing.T, h *testHarness, upSEID uint64) {
	t.Helper()
	sess, ok := h.srv.Session(upSEID)
	if !ok {
		t.Fatal("session was deleted by a request that should have been rejected")
	}
	if sess.FARs[1].ApplyAction != ie.ApplyActionFORW {
		t.Fatalf("FAR 1 ApplyAction = %#x, want FORW — modified by a request that should have been rejected", sess.FARs[1].ApplyAction)
	}
}

// TestSessionRequests_UnassociatedPeerRejected is audit H-9: TS 29.244
// §5.8.3 — with no PFCP Association the UP function "shall reject any
// incoming PFCP Session related messages from that CP function, with a
// cause indicating that no PFCP association exists" (Cause 72).
func TestSessionRequests_UnassociatedPeerRejected(t *testing.T) {
	h := newHarness(t)
	upSEID := ownedSession(t, h)
	stranger := newOtherPeer(t, h) // never associates

	if cause, _ := stranger.modify(t, upSEID).Cause.CauseValue(); cause != ie.CauseNoEstablishedAssociation {
		t.Fatalf("modification from an unassociated peer: cause = %d, want %d", cause, ie.CauseNoEstablishedAssociation)
	}
	if cause, _ := stranger.delete(t, upSEID).Cause.CauseValue(); cause != ie.CauseNoEstablishedAssociation {
		t.Fatalf("deletion from an unassociated peer: cause = %d, want %d", cause, ie.CauseNoEstablishedAssociation)
	}
	assertUntouched(t, h, upSEID)
}

// TestSessionRequests_OtherCPRejected: an associated CP function that did
// not establish the session gets "Session context not found" — for it the
// F-SEID is unknown (§6.3.3.3/§6.3.4.3) — and the session is untouched.
func TestSessionRequests_OtherCPRejected(t *testing.T) {
	h := newHarness(t)
	upSEID := ownedSession(t, h)
	other := newOtherPeer(t, h)
	other.associate(t)

	if cause, _ := other.modify(t, upSEID).Cause.CauseValue(); cause != ie.CauseSessionContextNotFound {
		t.Fatalf("modification from another CP: cause = %d, want %d", cause, ie.CauseSessionContextNotFound)
	}
	resp := other.delete(t, upSEID)
	if cause, _ := resp.Cause.CauseValue(); cause != ie.CauseSessionContextNotFound {
		t.Fatalf("deletion from another CP: cause = %d, want %d", cause, ie.CauseSessionContextNotFound)
	}
	if len(resp.UsageReports) != 0 {
		t.Fatal("rejected deletion leaked usage reports")
	}
	assertUntouched(t, h, upSEID)
}

// TestSessionRequests_OwnerStillAccepted: the establishing CP function can
// still modify and delete its session.
func TestSessionRequests_OwnerStillAccepted(t *testing.T) {
	h := newHarness(t)
	upSEID := ownedSession(t, h)
	owner := &otherPeer{conn: h.client, h: h}
	if cause, _ := owner.modify(t, upSEID).Cause.CauseValue(); cause != ie.CauseRequestAccepted {
		t.Fatalf("owner modification cause = %d, want accepted", cause)
	}
	if cause, _ := owner.delete(t, upSEID).Cause.CauseValue(); cause != ie.CauseRequestAccepted {
		t.Fatalf("owner deletion cause = %d, want accepted", cause)
	}
	if _, ok := h.srv.Session(upSEID); ok {
		t.Fatal("session still present after the owner deleted it")
	}
}
