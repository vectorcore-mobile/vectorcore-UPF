package gtpc_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/diamtest"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"

	"vectorcore-upf/internal/diameter/peer"
	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/s6b"
)

// Audit M-6: the S6b session of a Create Session Request that fails after
// its AAR is terminated (RFC 6733 §8.4), and a re-attach terminates the
// old S6b session before authorizing the new one (TS 29.274 §7.2.1) —
// against a fake 3GPP AAA Server through the real S6b client.

// TS 29.273 §9.2.2.2.1: "<AA-Request> ::= < Diameter Header: 265, REQ,
// PXY, 16777272 >"; §9.2.2.3.1: "<Session-Termination-Request> ::= <
// Diameter Header: 275, REQ, PXY, 16777272 >".
const (
	s6bAppID     = 16777272
	s6bAACmdCode = 265
	s6bSTCmdCode = 275
)

// fakeS6bAAA records every AAR and STR in arrival order as "AAR <sid>" /
// "STR <sid>" and answers AARs with the result code aarResult returns
// (2001 by default).
type fakeS6bAAA struct {
	ts *diamtest.Server

	mu        sync.Mutex
	events    []string
	aarResult func(n int) uint32
	aars      int
}

func newFakeS6bAAA(t *testing.T) *fakeS6bAAA {
	t.Helper()
	// s6b.New loads the S6b dictionary into dict.Default, which this
	// in-process server's CEA advertises from, so it must run first.
	if _, err := s6b.New(peer.New(peer.Config{OriginHost: "x", OriginRealm: "x"}, slog.New(slog.NewTextHandler(io.Discard, nil))), s6b.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("s6b.New: %v", err)
	}
	f := &fakeS6bAAA{}
	mux := sm.New(&sm.Settings{OriginHost: "aaa.test", OriginRealm: "test", ProductName: "fake-aaa"})
	answer := func(c diam.Conn, m *diam.Message, result uint32) {
		a := m.Answer(result)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		if art, err := m.FindAVP(avp.AuthRequestType, 0); err == nil {
			a.NewAVP(avp.AuthRequestType, avp.Mbit, 0, art.Data)
		}
		_, _ = a.WriteTo(c)
	}
	mux.HandleIdx(diam.CommandIndex{AppID: s6bAppID, Code: s6bAACmdCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		f.mu.Lock()
		f.events = append(f.events, "AAR "+sessionIDOf(m))
		f.aars++
		result := uint32(2001)
		if f.aarResult != nil {
			result = f.aarResult(f.aars)
		}
		f.mu.Unlock()
		answer(c, m, result)
	}))
	mux.HandleIdx(diam.CommandIndex{AppID: s6bAppID, Code: s6bSTCmdCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		f.mu.Lock()
		f.events = append(f.events, "STR "+sessionIDOf(m))
		f.mu.Unlock()
		answer(c, m, 2001)
	}))
	f.ts = diamtest.NewServer(mux, dict.Default)
	t.Cleanup(f.ts.Close)
	return f
}

func sessionIDOf(m *diam.Message) string {
	a, err := m.FindAVP(avp.SessionID, 0)
	if err != nil {
		return "?"
	}
	return string(a.Data.(datatype.UTF8String))
}

func (f *fakeS6bAAA) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *fakeS6bAAA) setAARResult(fn func(n int) uint32) {
	f.mu.Lock()
	f.aarResult = fn
	f.mu.Unlock()
}

// aarSessions returns the Session-Ids of the AARs, in order.
func (f *fakeS6bAAA) aarSessions() []string {
	var out []string
	for _, e := range f.log() {
		if sid, ok := strings.CutPrefix(e, "AAR "); ok {
			out = append(out, sid)
		}
	}
	return out
}

func (f *fakeS6bAAA) strCount(sid string) int {
	n := 0
	for _, e := range f.log() {
		if e == "STR "+sid {
			n++
		}
	}
	return n
}

func newS6bClient(t *testing.T, aaa *fakeS6bAAA) *s6b.Client {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test", ProductName: "vectorcore-smf-test",
		RetryDelay: 50 * time.Millisecond,
		Peers:      []peer.PeerConfig{{Name: "aaa", Address: aaa.ts.Addr}},
	}, log)
	c, err := s6b.New(peers, s6b.Config{OriginHost: "smf.test", OriginRealm: "test", DestinationRealm: "test", RequestTimeoutSeconds: 2}, log)
	if err != nil {
		t.Fatalf("s6b.New: %v", err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for !peers.HasReadyPeer(s6bAppID) {
		if time.Now().After(deadline) {
			t.Fatal("S6b peer never became Ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return c
}

// m6Provisioner is the stub UPF with a switchable Session Establishment
// failure and a slow Session Deletion.
type m6Provisioner struct {
	*dataplane.StubProvisioner
	failProvision atomic.Bool
	releaseDelay  time.Duration
}

func (p *m6Provisioner) Provision(ctx context.Context, ref dataplane.SessionRef) (dataplane.Provisioned, error) {
	if p.failProvision.Load() {
		return dataplane.Provisioned{}, errors.New("test: PFCP Session Establishment rejected")
	}
	return p.StubProvisioner.Provision(ctx, ref)
}

func (p *m6Provisioner) Release(ctx context.Context, ref dataplane.SessionRef, prov dataplane.Provisioned) dataplane.Usage {
	time.Sleep(p.releaseDelay)
	return p.StubProvisioner.Release(ctx, ref, prov)
}

// newM6Server: S2b enabled, APN "ims" with S6b authorization, the fake AAA
// and the m6Provisioner.
func newM6Server(t *testing.T, poolCIDR string, releaseDelay time.Duration) (*testServer, *fakeS6bAAA, *m6Provisioner) {
	t.Helper()
	aaa := newFakeS6bAAA(t)
	dp := &m6Provisioner{StubProvisioner: dataplane.NewStubProvisioner(testUPFAddr), releaseDelay: releaseDelay}
	s := newTestServerS6b(t, poolCIDR, []*gtpc.APN{{Name: "ims", S6bIMSAuth: true}}, dp, newS6bClient(t, aaa), true, false)
	return s, aaa, dp
}

func s2bAttach(t *testing.T, s *testServer, seq uint32, imsi string) (uint8, uint32) {
	t.Helper()
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(seq, imsi, "ims", ie.PDNTypeIPv4, 0xE000+seq, ie.IFTypeS2BePDGGTPC)))
	if cause != ie.CauseRequestAccepted {
		return cause, 0
	}
	return cause, smfControlTEID(t, ies)
}

// TestS6b_STRWhenEstablishmentFails: the UPF refuses the session after
// the AAR succeeded — the Create Session is rejected and that S6b session
// is terminated.
func TestS6b_STRWhenEstablishmentFails(t *testing.T) {
	s, aaa, dp := newM6Server(t, "10.45.0.0/28", 0)
	dp.failProvision.Store(true)
	if cause, _ := s2bAttach(t, s, 1, "001010000000601"); cause == ie.CauseRequestAccepted {
		t.Fatal("Create Session accepted with a failing UPF")
	}
	sids := aaa.aarSessions()
	if len(sids) != 1 {
		t.Fatalf("AARs %v, want 1", sids)
	}
	waitFor(t, "the STR", func() bool { return aaa.strCount(sids[0]) == 1 })
}

// TestS6b_STRWhenPoolExhausted: the address pool runs out after the AAR.
// Only the rejected request's S6b session is terminated.
func TestS6b_STRWhenPoolExhausted(t *testing.T) {
	s, aaa, _ := newM6Server(t, "10.45.0.0/30", 0)
	var accepted int
	var rejectedSeq uint32
	for seq := uint32(1); seq <= 8 && rejectedSeq == 0; seq++ {
		cause, _ := s2bAttach(t, s, seq, fmt.Sprintf("00101000000%04d", 700+seq))
		switch cause {
		case ie.CauseRequestAccepted:
			accepted++
		case ie.CauseAllDynamicAddressesOccupied:
			rejectedSeq = seq
		default:
			t.Fatalf("cause %d", cause)
		}
	}
	if rejectedSeq == 0 || accepted == 0 {
		t.Fatalf("accepted %d, never exhausted the pool", accepted)
	}
	sids := aaa.aarSessions()
	if len(sids) != accepted+1 {
		t.Fatalf("%d AARs for %d accepted + 1 rejected", len(sids), accepted)
	}
	last := sids[len(sids)-1]
	waitFor(t, "the rejected request's STR", func() bool { return aaa.strCount(last) == 1 })
	time.Sleep(100 * time.Millisecond)
	for _, sid := range sids[:accepted] {
		if n := aaa.strCount(sid); n != 0 {
			t.Fatalf("live session %s got %d STRs", sid, n)
		}
	}
}

// TestS6b_RejectedAARSendsNoSTR: a denied authorization has no session to
// terminate.
func TestS6b_RejectedAARSendsNoSTR(t *testing.T) {
	s, aaa, _ := newM6Server(t, "10.45.0.0/28", 0)
	aaa.setAARResult(func(int) uint32 { return 5003 }) // DIAMETER_AUTHORIZATION_REJECTED
	if cause, _ := s2bAttach(t, s, 1, "001010000000602"); cause != ie.CauseUserAuthenticationFailed {
		t.Fatalf("cause %d, want %d", cause, ie.CauseUserAuthenticationFailed)
	}
	time.Sleep(200 * time.Millisecond)
	if l := aaa.log(); len(l) != 1 {
		t.Fatalf("AAA saw %v, want the AAR only", l)
	}
}

// TestS6b_DeleteSessionSendsOneSTR: a normal release terminates the S6b
// session exactly once (the deferred M-6 guard does not fire for a stored
// session).
func TestS6b_DeleteSessionSendsOneSTR(t *testing.T) {
	s, aaa, _ := newM6Server(t, "10.45.0.0/28", 0)
	_, teid := s2bAttach(t, s, 1, "001010000000603")
	sid := aaa.aarSessions()[0]
	time.Sleep(100 * time.Millisecond)
	if n := aaa.strCount(sid); n != 0 {
		t.Fatalf("%d STRs for a stored session before Delete Session", n)
	}
	deleteSession(t, s, 2, teid)
	waitFor(t, "the STR", func() bool { return aaa.strCount(sid) == 1 })
	time.Sleep(100 * time.Millisecond)
	if n := aaa.strCount(sid); n != 1 {
		t.Fatalf("%d STRs, want 1", n)
	}
}

// TestS6b_ReattachTerminatesOldBeforeNewAAR: TS 29.274 §7.2.1 "Before
// creating the new session, the PGW should delete ... the existing PDN
// connection context" — the old S6b session's STR reaches the AAA server
// before the new AAR, although the rest of the old session's teardown
// (here a slow UPF deletion) is still running.
func TestS6b_ReattachTerminatesOldBeforeNewAAR(t *testing.T) {
	s, aaa, _ := newM6Server(t, "10.45.0.0/28", 500*time.Millisecond)
	const imsi = "001010000000604"
	if cause, _ := s2bAttach(t, s, 1, imsi); cause != ie.CauseRequestAccepted {
		t.Fatalf("first attach cause %d", cause)
	}
	if cause, _ := s2bAttach(t, s, 2, imsi); cause != ie.CauseRequestAccepted {
		t.Fatalf("re-attach cause %d", cause)
	}
	sids := aaa.aarSessions()
	if len(sids) != 2 {
		t.Fatalf("AARs %v", sids)
	}
	want := []string{"AAR " + sids[0], "STR " + sids[0], "AAR " + sids[1]}
	if got := aaa.log(); len(got) < 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("AAA saw %v, want %v", got, want)
	}
	time.Sleep(700 * time.Millisecond) // the old session's background teardown ends
	if n := aaa.strCount(sids[0]); n != 1 {
		t.Fatalf("old session got %d STRs, want 1", n)
	}
	if n := aaa.strCount(sids[1]); n != 0 {
		t.Fatalf("new session got %d STRs, want 0", n)
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatalf("%d sessions, want 1", s.handler.Sessions().Len())
	}
}

// TestS6b_FailedReauthStillReleasesOld pins TS 29.274 §7.2.1: the
// colliding request replaces the old PDN connection whether or not the
// new one is authorized (the audit's M-6 second half is not a defect).
func TestS6b_FailedReauthStillReleasesOld(t *testing.T) {
	s, aaa, dp := newM6Server(t, "10.45.0.0/28", 0)
	const imsi = "001010000000605"
	if cause, _ := s2bAttach(t, s, 1, imsi); cause != ie.CauseRequestAccepted {
		t.Fatalf("first attach cause %d", cause)
	}
	aaa.setAARResult(func(int) uint32 { return 5003 })
	if cause, _ := s2bAttach(t, s, 2, imsi); cause != ie.CauseUserAuthenticationFailed {
		t.Fatalf("re-attach cause %d, want %d", cause, ie.CauseUserAuthenticationFailed)
	}
	sids := aaa.aarSessions()
	waitFor(t, "the old session's release", func() bool { return s.handler.Sessions().Len() == 0 && dp.Releases() == 1 })
	if n := aaa.strCount(sids[0]); n != 1 {
		t.Fatalf("old session got %d STRs, want 1", n)
	}
	if n := aaa.strCount(sids[1]); n != 0 {
		t.Fatalf("denied authorization got %d STRs, want 0", n)
	}
}

// TestS6b_ReattachWithoutAARKeepsBackgroundSTR: when the new request will
// not send an AAR (S6b off for its APN), the old session's STR stays in
// the background release (audit M-4) — still exactly one.
func TestS6b_ReattachWithoutAARKeepsBackgroundSTR(t *testing.T) {
	aaa := newFakeS6bAAA(t)
	dp := &m6Provisioner{StubProvisioner: dataplane.NewStubProvisioner(testUPFAddr)}
	ims := &gtpc.APN{Name: "ims", S6bIMSAuth: true}
	s := newTestServerS6b(t, "10.45.0.0/28", []*gtpc.APN{ims, {Name: "internet"}}, dp, newS6bClient(t, aaa), true, false)
	const imsi = "001010000000606"
	if cause, _ := s2bAttach(t, s, 1, imsi); cause != ie.CauseRequestAccepted {
		t.Fatalf("first attach cause %d", cause)
	}
	sid := aaa.aarSessions()[0]
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(2, imsi, "internet", ie.PDNTypeIPv4, 0xE002, ie.IFTypeS2BePDGGTPC)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("re-attach cause %d", cause)
	}
	waitFor(t, "the old session's STR", func() bool { return aaa.strCount(sid) == 1 })
	if n := len(aaa.aarSessions()); n != 1 {
		t.Fatalf("%d AARs, want 1", n)
	}
}
