package gtpc_test

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
)

// Audit H-1: GTPv2-C peer restart detection and path management (TS
// 23.007 Rel-15 §18, §20, §17.1A.1) and the release of every PDN
// connection when the UPF lost them (§17.1A.4).

// localPeer is the address the test socket sends from, so a peer's F-TEID
// and its Echo Requests' source address name the same entity (§18).
var localPeer = netip.MustParseAddr("127.0.0.1")

// withIEs appends extra IEs to an encoded GTPv2-C message.
func withIEs(t *testing.T, raw []byte, extra ...*ie.IE) []byte {
	t.Helper()
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	out, err := message.Marshal(hdr, append(ies, extra...))
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return out
}

func s5Req(t *testing.T, seq uint32, imsi string, peerIP netip.Addr, recovery *ie.IE) []byte {
	raw := csReq(seq, imsi, "internet", peerIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5000+seq, 0x6000+seq, 5, ie.RATTypeEUTRAN, nil)
	if recovery != nil {
		raw = withIEs(t, raw, recovery)
	}
	return raw
}

func echoReq(seq uint32, rc uint8) []byte {
	raw, _ := message.MarshalEchoRequest(seq, &rc)
	return raw
}

// TestPeerRestart_EchoRequest: a newer Restart counter in the peer's Echo
// Request releases every PDN connection of that peer, with its UPF state
// (§17.1A.1 "freeing any internal PGW resources"); the same or an older
// counter changes nothing. The Echo Request is answered either way.
func TestPeerRestart_EchoRequest(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dp)
	accept(t, s, s5Req(t, 1, "001010000000101", localPeer, ie.NewRecovery(5)))
	accept(t, s, s5Req(t, 2, "001010000000102", localPeer, nil))

	for seq, rc := range map[uint32]uint8{10: 5, 11: 4} {
		if hdr, _, err := message.Parse(s.sendRecvRaw(t, echoReq(seq, rc))); err != nil || hdr.MessageType != message.MsgTypeEchoResponse {
			t.Fatalf("Echo Request (Recovery %d) not answered: %v", rc, err)
		}
	}
	if n := s.handler.Sessions().Len(); n != 2 {
		t.Fatalf("sessions = %d after an unchanged/older Restart counter, want 2", n)
	}

	if hdr, _, err := message.Parse(s.sendRecvRaw(t, echoReq(12, 6))); err != nil || hdr.MessageType != message.MsgTypeEchoResponse {
		t.Fatalf("Echo Request (Recovery 6) not answered: %v", err)
	}
	if n := s.handler.Sessions().Len(); n != 0 {
		t.Fatalf("sessions = %d after the peer restarted, want 0", n)
	}
	waitFor(t, "the UPF sessions to be released", func() bool { return dp.Releases() == 2 })
}

// TestPeerRestart_CreateSessionCarriesNewCounter: a Create Session Request
// from a restarted SGW (its first contact, so it carries Recovery, TS
// 29.274 Table 7.2.1-1 "This IE shall be included ... if contacting the
// peer node for the first time") releases the SGW's old PDN connections
// first, then is handled normally — its own session is not released.
func TestPeerRestart_CreateSessionCarriesNewCounter(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	accept(t, s, s5Req(t, 1, "001010000000201", localPeer, ie.NewRecovery(250)))
	accept(t, s, s5Req(t, 2, "001010000000202", localPeer, ie.NewRecovery(2))) // 250 → 2 across the roll-over
	sess := onlySession(t, s)
	if sess.IMSI != "001010000000202" {
		t.Fatalf("remaining session IMSI %s, want the new SGW incarnation's", sess.IMSI)
	}
}

// TestPeerRestart_OtherPeerUntouched: the restart releases only the
// restarted peer's PDN connections (§17.1A.1 "associated with the peer
// node").
func TestPeerRestart_OtherPeerUntouched(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	accept(t, s, s5Req(t, 1, "001010000000301", localPeer, ie.NewRecovery(1)))
	accept(t, s, s5Req(t, 2, "001010000000302", netip.MustParseAddr("10.1.1.1"), ie.NewRecovery(1)))
	s.sendRecvRaw(t, echoReq(3, 2))
	if sess := onlySession(t, s); sess.SGWControlFTEID.IPv4 != netip.MustParseAddr("10.1.1.1") {
		t.Fatalf("remaining session's peer = %s, want the peer that did not restart", sess.SGWControlFTEID.IPv4)
	}
}

// fakeEchoPeer listens on oldPeerIP:2123 and answers Echo Requests with
// Recovery rc (none at all while rc < 0).
type fakeEchoPeer struct {
	rc   atomic.Int32
	echo atomic.Int32 // Echo Requests received
	gotR atomic.Bool  // every Echo Request carried Recovery
}

func newFakeEchoPeer(t *testing.T, rc int32) *fakeEchoPeer {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: oldPeerIP.AsSlice(), Port: 2123})
	if err != nil {
		t.Skipf("cannot bind %s:2123: %v", oldPeerIP, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	p := &fakeEchoPeer{}
	p.rc.Store(rc)
	p.gotR.Store(true)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			hdr, ies, err := message.Parse(buf[:n])
			if err != nil || hdr.MessageType != message.MsgTypeEchoRequest {
				continue
			}
			p.echo.Add(1)
			if ie.FindFirst(ies, ie.TypeRecovery) == nil {
				p.gotR.Store(false)
			}
			rc := p.rc.Load()
			if rc < 0 {
				continue
			}
			resp, _ := message.MarshalEchoResponse(message.ParseEchoRequest(hdr, ies), uint8(rc))
			_, _ = c.WriteToUDP(resp, from)
		}
	}()
	return p
}

// TestProbePeers covers RunPathManagement's rounds (§20.1, §20.2.1):
//   - a peer heard from within the interval is not probed;
//   - otherwise it gets an Echo Request carrying Recovery (M, Table
//     7.1.1-1); an answer with the same counter keeps its sessions, a
//     newer one releases them;
//   - no answer keeps the sessions until the maximum path failure
//     duration, then releases them.
func TestProbePeers(t *testing.T) {
	ctx := context.Background()
	newSession := func(t *testing.T, s *testServer, seq uint32) {
		accept(t, s, s5Req(t, seq, "001010000000401", oldPeerIP, ie.NewRecovery(9)))
	}

	t.Run("recently heard", func(t *testing.T) {
		s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
		peer := newFakeEchoPeer(t, 9)
		newSession(t, s, 1)
		s.handler.ProbePeers(ctx, time.Hour, 0)
		if peer.echo.Load() != 0 {
			t.Fatal("Echo Request sent to a peer heard from within the interval")
		}
		if s.handler.Sessions().Len() != 1 {
			t.Fatal("session released")
		}
	})
	t.Run("answers", func(t *testing.T) {
		s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
		peer := newFakeEchoPeer(t, 9)
		newSession(t, s, 1)
		s.handler.ProbePeers(ctx, 0, 0)
		if peer.echo.Load() != 1 || !peer.gotR.Load() {
			t.Fatalf("Echo Requests = %d (Recovery present: %v), want 1 with Recovery", peer.echo.Load(), peer.gotR.Load())
		}
		if s.handler.Sessions().Len() != 1 {
			t.Fatal("session released though the peer answered with an unchanged Restart counter")
		}
		peer.rc.Store(10)
		s.handler.ProbePeers(ctx, 0, time.Hour)
		if s.handler.Sessions().Len() != 0 {
			t.Fatal("session kept though the Echo Response showed the peer restarted")
		}
	})
	t.Run("silent", func(t *testing.T) {
		s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
		newFakeEchoPeer(t, -1)
		newSession(t, s, 1)
		s.handler.ProbePeers(ctx, 0, time.Hour)
		if s.handler.Sessions().Len() != 1 {
			t.Fatal("session released before the maximum path failure duration")
		}
		s.handler.ProbePeers(ctx, 0, 0)
		if s.handler.Sessions().Len() != 0 {
			t.Fatal("session kept past the maximum path failure duration")
		}
	})
}

// TestReleaseAllUPFSessionsLost (§17.1A.4): every PDN connection is
// released without PFCP, and each access peer gets a Delete Bearer
// Request for the whole PDN connection (LBI, Table 7.2.9.2-1) — with
// Cause "Reactivation requested" on S5/S8, and no Cause on S2b, where no
// table row covers this case.
func TestReleaseAllUPFSessionsLost(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dp, true, false)
	peer := newFakeOldPeer(t, false)
	accept(t, s, csReq(1, "001010000000501", "internet", oldPeerIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5501, 0x6601, 5, ie.RATTypeEUTRAN, nil))
	accept(t, s, csReq(2, "001010000000502", "internet", oldPeerIP, ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E1, 0x7701, 6, ie.RATTypeWLAN, nil))

	s.handler.ReleaseAllUPFSessionsLost("test")
	if n := s.handler.Sessions().Len(); n != 0 {
		t.Fatalf("sessions = %d right after the UPF loss, want 0", n)
	}
	got := map[uint32][]*ie.IE{}
	for i := 0; i < 2; i++ {
		raw := peer.next(t, 5*time.Second)
		if raw == nil {
			t.Fatalf("Delete Bearer Requests received = %d, want 2", i)
		}
		hdr, ies, err := message.Parse(raw)
		if err != nil || hdr.MessageType != message.MsgTypeDeleteBearerRequest {
			t.Fatalf("got message type %d (%v), want Delete Bearer Request", hdr.MessageType, err)
		}
		got[hdr.TEID] = ies
	}
	for teid, want := range map[uint32]struct {
		lbi   uint8
		cause uint8
	}{0x5501: {5, ie.CauseReactivationRequested}, 0xE0E1: {6, 0}} {
		ies, ok := got[teid]
		if !ok {
			t.Fatalf("no Delete Bearer Request to header TEID %#x (C4: the peer's control TEID)", teid)
		}
		if v, _ := ie.FindInstance(ies, ie.TypeEBI, 0).EBIValue(); v != want.lbi {
			t.Fatalf("TEID %#x: LBI = %d, want %d", teid, v, want.lbi)
		}
		c := ie.FindFirst(ies, ie.TypeCause)
		switch {
		case want.cause == 0 && c != nil:
			t.Fatalf("TEID %#x: S2b Delete Bearer Request carries a Cause", teid)
		case want.cause != 0 && c == nil:
			t.Fatalf("TEID %#x: no Cause, want %d", teid, want.cause)
		case want.cause != 0:
			if v, _ := c.CauseValue(); v != want.cause {
				t.Fatalf("TEID %#x: Cause = %d, want %d", teid, v, want.cause)
			}
		}
	}
	time.Sleep(100 * time.Millisecond) // let the background releases finish
	if n := dp.Releases(); n != 0 {
		t.Fatalf("PFCP releases = %d, want 0: the UPF has nothing left to delete", n)
	}
	if n := dp.Forgets(); n != 2 {
		t.Fatalf("Forget calls = %d, want 2: the lost sessions' CP SEIDs are free (audit M-8)", n)
	}
}
