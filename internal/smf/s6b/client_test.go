package s6b

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/diamtest"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"

	"vectorcore-upf/internal/diameter/peer"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(nil, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

// fakeAAA is a minimal Diameter S6b server (the 3GPP AAA Server role, for
// testing this package's client role only — never used outside _test.go
// files, see doc.go's hard scope boundary). Mirrors internal/smf/gy's
// fakeOCS exactly.
type fakeAAA struct {
	ts  *diamtest.Server
	mux *sm.StateMachine

	imsi, apn string

	// strSessionID/strTerminationCause/strReceived (Stage D Phase 11b)
	// record the last STR this fake server received, so
	// TestSendSTR_Success can assert on what SendSTR actually sent.
	strSessionID        string
	strTerminationCause uint32
	strReceived         chan struct{}
}

func newFakeAAA(t *testing.T, aaaBuilder func(req *diam.Message) *diam.Message) *fakeAAA {
	t.Helper()
	// This in-process fake server shares this test binary's dict.Default
	// with the Client under test (real deployments' AAA server is a
	// separate process with its own dictionary state — this is purely a
	// test-harness ordering concern). go-diameter's sm derives a
	// connection's advertised-CEA application set from dict.Default's
	// currently-loaded applications, so the S6b application must be
	// registered before this fake server is constructed, not only before
	// the Client is (which is what New's own loadDictionary call
	// guarantees for production ordering, where the real peer is a
	// separate process and this ordering concern does not exist).
	if err := loadDictionary(); err != nil {
		t.Fatalf("loadDictionary: %v", err)
	}
	settings := &sm.Settings{
		OriginHost:  "aaa.test",
		OriginRealm: "test",
		ProductName: "fake-aaa",
	}
	mux := sm.New(settings)
	f := &fakeAAA{mux: mux}
	mux.HandleIdx(diam.CommandIndex{AppID: s6bApplicationID, Code: s6bAACommandCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		if un, err := m.FindAVP(avp.UserName, 0); err == nil {
			if v, ok := un.Data.(datatype.UTF8String); ok {
				f.imsi = string(v)
			}
		}
		if ss, err := m.FindAVP(avp.ServiceSelection, 0); err == nil {
			if v, ok := ss.Data.(datatype.UTF8String); ok {
				f.apn = string(v)
			}
		}
		resp := aaaBuilder(m)
		if _, err := resp.WriteTo(c); err != nil {
			t.Logf("fakeAAA: write AAA failed: %v", err)
		}
	}))
	// Stage D Phase 11b: STR handling — records the received
	// Session-Id/Termination-Cause and answers STA(2001), mirroring
	// successAAA's shape.
	mux.HandleIdx(diam.CommandIndex{AppID: s6bApplicationID, Code: s6bSTRCommandCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		if sid, err := m.FindAVP(avp.SessionID, 0); err == nil {
			if v, ok := sid.Data.(datatype.UTF8String); ok {
				f.strSessionID = string(v)
			}
		}
		if tc, err := m.FindAVP(avp.TerminationCause, 0); err == nil {
			if v, ok := tc.Data.(datatype.Enumerated); ok {
				f.strTerminationCause = uint32(v)
			}
		}
		a := m.Answer(diameterSuccess)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		if _, err := a.WriteTo(c); err != nil {
			t.Logf("fakeAAA: write STA failed: %v", err)
		}
		close(f.strReceived)
	}))
	f.strReceived = make(chan struct{})
	f.ts = diamtest.NewServer(mux, dict.Default)
	return f
}

func (f *fakeAAA) close() { f.ts.Close() }

func successAAA(m *diam.Message) *diam.Message {
	a := m.Answer(diameterSuccess)
	sid, _ := m.FindAVP(avp.SessionID, 0)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	art, _ := m.FindAVP(avp.AuthRequestType, 0)
	a.NewAVP(avp.AuthRequestType, avp.Mbit, 0, art.Data)
	return a
}

func rejectAAA(m *diam.Message) *diam.Message {
	a := m.Answer(5003) // RFC 6733 §7.1.3: DIAMETER_AUTHORIZATION_REJECTED
	sid, _ := m.FindAVP(avp.SessionID, 0)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	art, _ := m.FindAVP(avp.AuthRequestType, 0)
	a.NewAVP(avp.AuthRequestType, avp.Mbit, 0, art.Data)
	return a
}

// dialTestClient mirrors internal/smf/gy's identically-named helper.
func dialTestClient(t *testing.T, addr string) *Client {
	t.Helper()
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test",
		ProductName: "vectorcore-smf-test",
		RetryDelay:  50 * time.Millisecond,
		Peers:       []peer.PeerConfig{{Name: "test-aaa", Address: addr}},
	}, discardLogger())
	cfg := Config{
		OriginHost: "smf.test", OriginRealm: "test",
		DestinationRealm: "test", RequestTimeoutSeconds: 3,
	}
	c, err := New(peers, cfg, discardLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.peers.HasReadyPeer(s6bApplicationID) {
			return c
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("s6b test client never reached Ready against %s", addr)
	return nil
}

func TestSendAAR_Success(t *testing.T) {
	aaa := newFakeAAA(t, successAAA)
	defer aaa.close()
	c := dialTestClient(t, aaa.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendAAR(ctx, AARParams{IMSI: "001010000000001", APN: "internet"})
	if err != nil {
		t.Fatalf("SendAAR: %v", err)
	}
	if res.ResultCode != diameterSuccess || !res.Authorized {
		t.Fatalf("res = %+v, want ResultCode=%d Authorized=true", res, diameterSuccess)
	}
	if aaa.imsi != "001010000000001" {
		t.Fatalf("fakeAAA saw User-Name = %q, want IMSI", aaa.imsi)
	}
	if aaa.apn != "internet" {
		t.Fatalf("fakeAAA saw Service-Selection = %q, want APN", aaa.apn)
	}
}

func TestSendAAR_Rejected(t *testing.T) {
	aaa := newFakeAAA(t, rejectAAA)
	defer aaa.close()
	c := dialTestClient(t, aaa.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendAAR(ctx, AARParams{IMSI: "001010000000001", APN: "internet"})
	if err != nil {
		t.Fatalf("SendAAR: %v", err)
	}
	if res.Authorized {
		t.Fatalf("res.Authorized = true for a rejected AAR, want false (ResultCode=%d)", res.ResultCode)
	}
	if res.ResultCode != 5003 {
		t.Fatalf("ResultCode = %d, want 5003 (DIAMETER_AUTHORIZATION_REJECTED)", res.ResultCode)
	}
}

// TestSendSTR_Success proves SendSTR (Stage D Phase 11b) sends a real
// Session-Termination-Request over a live Diameter connection and
// carries the correct Session-Id (the same one SendAAR generated —
// TS 29.273 §9.2.2.3.1's STR must identify which S6b session to
// terminate) and Termination-Cause.
func TestSendSTR_Success(t *testing.T) {
	aaa := newFakeAAA(t, successAAA)
	defer aaa.close()
	c := dialTestClient(t, aaa.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendAAR(ctx, AARParams{IMSI: "001010000000001", APN: "internet"})
	if err != nil {
		t.Fatalf("SendAAR: %v", err)
	}
	if res.SessionID == "" {
		t.Fatal("AAAResult.SessionID is empty, want the Session-Id SendAAR generated")
	}

	c.SendSTR(ctx, res.SessionID)

	select {
	case <-aaa.strReceived:
	case <-time.After(3 * time.Second):
		t.Fatal("fake AAA never received an STR")
	}
	if aaa.strSessionID != res.SessionID {
		t.Fatalf("STR Session-Id = %q, want %q (the same session AAR established)", aaa.strSessionID, res.SessionID)
	}
	if aaa.strTerminationCause != terminationCauseLogout {
		t.Fatalf("STR Termination-Cause = %d, want %d", aaa.strTerminationCause, terminationCauseLogout)
	}
}

func TestSendAAR_NoPeerAvailable(t *testing.T) {
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test",
		ProductName: "vectorcore-smf-test",
	}, discardLogger())
	cfg := Config{OriginHost: "smf.test", OriginRealm: "test", DestinationRealm: "test", RequestTimeoutSeconds: 1}
	c, err := New(peers, cfg, discardLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.SendAAR(ctx, AARParams{IMSI: "001010000000001", APN: "internet"}); err == nil {
		t.Fatal("SendAAR succeeded with no configured/connected peer, want an error")
	}
}
