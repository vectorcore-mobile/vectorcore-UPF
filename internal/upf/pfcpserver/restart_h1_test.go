package pfcpserver

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
)

// Audit H-1: TS 23.007 Rel-15 §19A / §17.1A.3 and TS 29.244 Rel-15 Table
// 7.4.4.1-1 NOTE on the UP function side.

// h1Session associates the harness CP (Node ID 127.0.0.1, Recovery Time
// Stamp 999) and establishes one session, returning its UP SEID and
// uplink TEID.
func h1Session(t *testing.T, h *testHarness) (uint64, uint32) {
	t.Helper()
	h.associate(t)
	resp := establishDefault(t, h)
	up, err := resp.UPFSEID.FSEIDValue()
	if err != nil {
		t.Fatalf("UP F-SEID: %v", err)
	}
	sess, ok := h.srv.Session(up.SEID)
	if !ok {
		t.Fatal("session not stored")
	}
	var teid uint32
	for _, pdr := range sess.PDRs {
		if pdr.LocalTEID != 0 {
			teid = pdr.LocalTEID
		}
	}
	if teid == 0 || !h.srv.HasLocalTEID(teid) {
		t.Fatalf("uplink TEID %#x not allocated", teid)
	}
	return up.SEID, teid
}

func assertGone(t *testing.T, h *testHarness, upSEID uint64, teid uint32) {
	t.Helper()
	if _, ok := h.srv.Session(upSEID); ok {
		t.Fatal("session still present")
	}
	if h.srv.HasLocalTEID(teid) {
		t.Fatalf("TEID %#x still allocated after its session was deleted", teid)
	}
}

func heartbeatRequest(t *testing.T, h *testHarness, ts uint32) {
	t.Helper()
	raw, _ := message.MarshalHeartbeatRequest(h.client.AllocSeq(), ts)
	resp, err := message.ParseHeartbeatResponse(h.sendRaw(t, raw))
	if err != nil {
		t.Fatalf("ParseHeartbeatResponse: %v", err)
	}
	if v, _ := resp.RecoveryTimeStamp.RecoveryTimeStampValue(); v != 1000 {
		t.Fatalf("Heartbeat Response Recovery Time Stamp = %d, want the UPF's 1000", v)
	}
}

// TestAssociationSetup_SameNodeIDDeletesSessions: Table 7.4.4.1-1 NOTE —
// "deleting the existing PFCP association and associated PFCP sessions,
// if a PFCP association was already established for the Node ID received
// in the request, regardless of the Recovery Timestamp received in the
// request". The harness re-associates with the same Recovery Time Stamp.
func TestAssociationSetup_SameNodeIDDeletesSessions(t *testing.T) {
	h := newHarness(t)
	upSEID, teid := h1Session(t, h)
	h.associate(t)
	assertGone(t, h, upSEID, teid)
	if got := h.srv.AssociatedPeers(); len(got) != 1 {
		t.Fatalf("associations = %v, want exactly the new one", got)
	}
	// The new association is usable.
	establishDefault(t, h)
}

// TestAssociationSetup_SameNodeIDFromOtherAddress: the Node ID, not the
// address, identifies the association (§6.2.6.2.2), so a CP function that
// comes back on another address replaces its old association too.
func TestAssociationSetup_SameNodeIDFromOtherAddress(t *testing.T) {
	h := newHarness(t)
	upSEID, teid := h1Session(t, h)
	other := newOtherPeer(t, h)
	raw, _ := message.MarshalAssociationSetupRequest(other.conn.AllocSeq(), ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1")), 5000)
	if _, err := message.ParseAssociationSetupResponse(other.send(t, raw)); err != nil {
		t.Fatalf("ParseAssociationSetupResponse: %v", err)
	}
	assertGone(t, h, upSEID, teid)
	if h.srv.isAssociated(h.client.LocalAddr().(*net.UDPAddr)) {
		t.Fatal("the replaced association's address is still associated")
	}
}

// TestHeartbeatRequest_RecoveryTimeStamp covers the three §19A cases for
// a Heartbeat Request: equal (kept), larger (restart: sessions and
// association deleted), smaller (race: discarded, kept). The UPF answers
// every one (TS 29.244 §6.2.2.2).
func TestHeartbeatRequest_RecoveryTimeStamp(t *testing.T) {
	t.Run("same", func(t *testing.T) {
		h := newHarness(t)
		upSEID, _ := h1Session(t, h)
		heartbeatRequest(t, h, 999)
		if _, ok := h.srv.Session(upSEID); !ok {
			t.Fatal("session deleted on an unchanged Recovery Time Stamp")
		}
	})
	t.Run("older", func(t *testing.T) {
		h := newHarness(t)
		upSEID, _ := h1Session(t, h)
		heartbeatRequest(t, h, 998)
		heartbeatRequest(t, h, 999)
		if _, ok := h.srv.Session(upSEID); !ok {
			t.Fatal("session deleted on an older Recovery Time Stamp")
		}
	})
	t.Run("newer", func(t *testing.T) {
		h := newHarness(t)
		upSEID, teid := h1Session(t, h)
		heartbeatRequest(t, h, 1001)
		assertGone(t, h, upSEID, teid)
		// The restarted CP function has no association until it sets one
		// up: session requests get Cause 72.
		raw, _ := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upSEID)
		resp, err := message.ParseSessionDeletionResponse(h.sendRaw(t, raw))
		if err != nil {
			t.Fatalf("ParseSessionDeletionResponse: %v", err)
		}
		if c, _ := resp.Cause.CauseValue(); c != ie.CauseNoEstablishedAssociation {
			t.Fatalf("cause = %d, want %d (No established PFCP Association)", c, ie.CauseNoEstablishedAssociation)
		}
	})
	t.Run("unknown peer answered", func(t *testing.T) {
		h := newHarness(t)
		heartbeatRequest(t, h, 1) // never associated
	})
}

// answerHeartbeats makes the harness CP answer the UPF's Heartbeat
// Requests with Recovery Time Stamp ts.
func answerHeartbeats(h *testHarness, ts uint32) {
	h.client.SetHandler(func(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		if hdr.MessageType != message.MsgTypeHeartbeatRequest {
			return
		}
		req, err := message.ParseHeartbeatRequest(raw)
		if err != nil {
			return
		}
		resp, _ := message.MarshalHeartbeatResponse(req, ts)
		_ = conn.Reply(addr, resp)
	})
}

// upfConnFor gives the harness server its own Conn to originate Heartbeat
// Requests from (SetConn), as main does.
func upfConnFor(t *testing.T, h *testHarness) {
	t.Helper()
	c, err := transport.Listen("127.0.0.1:0", 1, 2, discardLogger())
	if err != nil {
		t.Fatalf("transport.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = c.Close() })
	h.srv.SetConn(c)
}

// TestHeartbeatPeers (§17.1A.3): the UPF's own Heartbeat Requests keep a
// CP function that answers with the same Recovery Time Stamp, delete the
// sessions of one that answers with a newer one, and delete the sessions
// of one that stays unanswered for the preconfigured time — but not
// before it.
func TestHeartbeatPeers(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		h := newHarness(t)
		upfConnFor(t, h)
		answerHeartbeats(h, 999)
		upSEID, _ := h1Session(t, h)
		h.srv.HeartbeatPeers(context.Background(), 0)
		if _, ok := h.srv.Session(upSEID); !ok {
			t.Fatal("session of a CP function that answered was deleted")
		}
	})
	t.Run("restarted", func(t *testing.T) {
		h := newHarness(t)
		upfConnFor(t, h)
		answerHeartbeats(h, 2000)
		upSEID, teid := h1Session(t, h)
		h.srv.HeartbeatPeers(context.Background(), time.Hour)
		assertGone(t, h, upSEID, teid)
	})
	t.Run("unreachable", func(t *testing.T) {
		h := newHarness(t)
		upfConnFor(t, h) // the harness CP never answers Heartbeat Requests
		upSEID, teid := h1Session(t, h)
		h.srv.HeartbeatPeers(context.Background(), time.Hour)
		if _, ok := h.srv.Session(upSEID); !ok {
			t.Fatal("session deleted before the CP function was unreachable for the preconfigured time")
		}
		h.srv.HeartbeatPeers(context.Background(), 0)
		assertGone(t, h, upSEID, teid)
		if len(h.srv.AssociatedPeers()) != 0 {
			t.Fatal("unreachable CP function's association kept")
		}
	})
	t.Run("timed from the unanswered request", func(t *testing.T) {
		// One unanswered request already lasts T1 × N1 (2 s here); with a
		// 1 s limit that first failure alone must drop the CP function.
		h := newHarness(t)
		upfConnFor(t, h)
		upSEID, teid := h1Session(t, h)
		h.srv.HeartbeatPeers(context.Background(), time.Second)
		assertGone(t, h, upSEID, teid)
	})
	t.Run("recovers", func(t *testing.T) {
		h := newHarness(t)
		upfConnFor(t, h)
		upSEID, _ := h1Session(t, h)
		h.srv.HeartbeatPeers(context.Background(), time.Hour) // unanswered once
		answerHeartbeats(h, 999)
		h.srv.HeartbeatPeers(context.Background(), time.Hour) // answered: the clock resets
		h.client.SetHandler(func(*transport.Conn, *net.UDPAddr, message.Header, []byte) {})
		h.srv.HeartbeatPeers(context.Background(), 10*time.Second) // a new outage (one unanswered request, T1 × N1 = 2 s), shorter than the limit
		if _, ok := h.srv.Session(upSEID); !ok {
			t.Fatal("an answered Heartbeat did not reset the unreachability clock")
		}
	})
}
