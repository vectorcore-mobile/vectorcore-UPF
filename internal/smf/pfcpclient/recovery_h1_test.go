package pfcpclient_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// Audit H-1: the SMF side of TS 23.007 Rel-15 §19A / §17.1A.4 / §20.2.9.2,
// against the real UPF PFCP server.

// upfEndpoint serves srv's PFCP on addr ("127.0.0.1:0" for any port) until
// stopped; the same srv can be served again on the same address, as a UPF
// whose path came back without a restart.
type upfEndpoint struct {
	conn   *transport.Conn
	cancel context.CancelFunc
}

func serveUPF(t *testing.T, srv *pfcpserver.Server, addr string) *upfEndpoint {
	t.Helper()
	var conn *transport.Conn
	var err error
	for i := 0; i < 50; i++ { // the previous socket on addr may take a moment to go
		if conn, err = transport.Listen(addr, 1, 1, discardLogger()); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("UPF listen %s: %v", addr, err)
	}
	conn.SetHandler(srv.Handle)
	srv.SetConn(conn)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = conn.Serve(ctx) }()
	e := &upfEndpoint{conn: conn, cancel: cancel}
	t.Cleanup(e.stop)
	return e
}

func (e *upfEndpoint) stop() { e.cancel(); _ = e.conn.Close() }

func (e *upfEndpoint) addr() string { return e.conn.LocalAddr().String() }

// lostRecorder records SessionsLostHandler calls.
type lostRecorder struct {
	mu      sync.Mutex
	reasons []string
}

func (r *lostRecorder) handle(reason string) {
	r.mu.Lock()
	r.reasons = append(r.reasons, reason)
	r.mu.Unlock()
}

func (r *lostRecorder) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reasons...)
}

func newRecoveryClient(t *testing.T, upfAddr string) (*pfcpclient.Client, *lostRecorder) {
	t.Helper()
	c, err := pfcpclient.New("127.0.0.1:0", 1, 1, netip.MustParseAddr("127.0.0.1"), upfAddr, discardLogger())
	if err != nil {
		t.Fatalf("pfcpclient.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = c.Close() })
	rec := &lostRecorder{}
	c.SetSessionsLostHandler(rec.handle)
	time.Sleep(20 * time.Millisecond)
	return c, rec
}

func establishOne(t *testing.T, c *pfcpclient.Client, cpSEID uint64) uint64 {
	t.Helper()
	pdr := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1))
	far := ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceCore)))
	res, err := c.EstablishSession(context.Background(), cpSEID, []*ie.IE{pdr}, []*ie.IE{far}, nil, nil)
	if err != nil {
		t.Fatalf("EstablishSession: %v", err)
	}
	return res.UPSEID
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestClient_AnswersUPFHeartbeat: TS 29.244 §6.2.2.2 — the SMF answers the
// UPF's Heartbeat Request, so the UPF (which deletes the sessions of an
// unanswered CP function, here at once) keeps them.
func TestClient_AnswersUPFHeartbeat(t *testing.T) {
	srv := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upf := serveUPF(t, srv, "127.0.0.1:0")
	c, rec := newRecoveryClient(t, upf.addr())
	if err := c.Associate(context.Background()); err != nil {
		t.Fatalf("Associate: %v", err)
	}
	upSEID := establishOne(t, c, 1)
	srv.HeartbeatPeers(context.Background(), 0)
	if _, ok := srv.Session(upSEID); !ok {
		t.Fatal("the UPF deleted the session: the SMF did not answer its Heartbeat Request")
	}
	if got := rec.get(); len(got) != 0 {
		t.Fatalf("sessions reported lost: %v", got)
	}
}

// TestRunHeartbeat_UPFRestart: a newer Recovery Time Stamp in a Heartbeat
// Response means the UPF restarted and lost every session: they are
// reported lost once, and the association is set up again (§17.1A.4).
func TestRunHeartbeat_UPFRestart(t *testing.T) {
	srvA := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upf := serveUPF(t, srvA, "127.0.0.1:0")
	addr := upf.addr()
	c, rec := newRecoveryClient(t, addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.RunHeartbeat(ctx, 50*time.Millisecond, time.Hour)
	waitUntil(t, "association", c.Associated)
	establishOne(t, c, 1)
	time.Sleep(200 * time.Millisecond) // a few Heartbeats store Recovery Time Stamp 1000

	upf.stop()
	srvB := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 2000, discardLogger())
	serveUPF(t, srvB, addr)
	waitUntil(t, "re-association with the restarted UPF", func() bool { return len(srvB.AssociatedPeers()) == 1 && c.Associated() })
	got := rec.get()
	if len(got) != 1 || !strings.Contains(got[0], "restarted") {
		t.Fatalf("sessions-lost reasons = %q, want one UPF restart", got)
	}
	establishOne(t, c, 2) // sessions can be set up again
}

// TestRunHeartbeat_PathDown: unanswered Heartbeats mark the path down and
// stop new sessions, but keep the existing ones (§20.2.1); when the same
// UPF answers again (same Recovery Time Stamp) nothing was lost.
func TestRunHeartbeat_PathDown(t *testing.T) {
	srv := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upf := serveUPF(t, srv, "127.0.0.1:0")
	addr := upf.addr()
	c, rec := newRecoveryClient(t, addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.RunHeartbeat(ctx, 50*time.Millisecond, time.Hour)
	waitUntil(t, "association", c.Associated)
	upSEID := establishOne(t, c, 1)

	upf.stop()
	waitUntil(t, "path down", func() bool { return !c.Associated() })
	if _, err := c.EstablishSession(context.Background(), 2, nil, nil, nil, nil); err == nil {
		t.Fatal("EstablishSession attempted while the path to the UPF is down")
	}
	serveUPF(t, srv, addr)
	waitUntil(t, "path restored", c.Associated)
	if got := rec.get(); len(got) != 0 {
		t.Fatalf("sessions reported lost after a short path failure: %v", got)
	}
	if _, ok := srv.Session(upSEID); !ok {
		t.Fatal("UPF session gone after a short path failure: the SMF re-associated")
	}
}

// TestRunHeartbeat_PathDownPastMaximum: past the maximum path failure
// duration (0 here: at once) the sessions are reported lost; when the UPF
// answers again the SMF sets up a new association, which deletes the
// UPF's stale sessions (TS 29.244 Table 7.4.4.1-1 NOTE).
func TestRunHeartbeat_PathDownPastMaximum(t *testing.T) {
	srv := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upf := serveUPF(t, srv, "127.0.0.1:0")
	addr := upf.addr()
	c, rec := newRecoveryClient(t, addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.RunHeartbeat(ctx, 50*time.Millisecond, 0)
	waitUntil(t, "association", c.Associated)
	establishOne(t, c, 1)

	upf.stop()
	waitUntil(t, "sessions reported lost", func() bool { return len(rec.get()) == 1 })
	if got := rec.get(); !strings.Contains(got[0], "maximum path failure") {
		t.Fatalf("reason = %q", got[0])
	}
	serveUPF(t, srv, addr)
	waitUntil(t, "re-association", c.Associated)
	waitUntil(t, "stale UPF sessions deleted", func() bool { return srv.SessionCount() == 0 })
}

// TestNoEstablishedAssociation_Recovers: a response with Cause 72 "No
// established PFCP Association" (§17.1A.4 NOTE) — here the UPF dropped
// the association because another Association Setup arrived for the
// SMF's Node ID — reports the sessions lost and re-associates at once,
// without waiting for the next Heartbeat.
func TestNoEstablishedAssociation_Recovers(t *testing.T) {
	srv := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upf := serveUPF(t, srv, "127.0.0.1:0")
	c, rec := newRecoveryClient(t, upf.addr())
	if err := c.Associate(context.Background()); err != nil {
		t.Fatalf("Associate: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.RunHeartbeat(ctx, time.Hour, time.Hour)
	upSEID := establishOne(t, c, 1)

	intruder, err := transport.Listen("127.0.0.1:0", 1, 1, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = intruder.Serve(ctx) }()
	defer intruder.Close()
	upfUDP, _ := net.ResolveUDPAddr("udp4", upf.addr())
	raw, _ := message.MarshalAssociationSetupRequest(intruder.AllocSeq(), ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1")), 7)
	if _, err := intruder.Send(ctx, upfUDP, raw); err != nil {
		t.Fatalf("intruder Association Setup: %v", err)
	}

	if err := c.ModifySession(context.Background(), upSEID, nil); err == nil {
		t.Fatal("ModifySession succeeded on a dropped association")
	}
	waitUntil(t, "recovery", func() bool { return len(rec.get()) == 1 && c.Associated() })
	if got := rec.get(); !strings.Contains(got[0], "no established PFCP Association") {
		t.Fatalf("reason = %q", got[0])
	}
}
