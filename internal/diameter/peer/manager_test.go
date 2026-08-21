package peer

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm/smpeer"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type testConn struct{}

func (testConn) Write([]byte) (int, error)             { return 0, nil }
func (testConn) WriteStream([]byte, uint) (int, error) { return 0, nil }
func (testConn) Close()                                {}
func (testConn) LocalAddr() net.Addr                   { return &net.TCPAddr{} }
func (testConn) RemoteAddr() net.Addr                  { return &net.TCPAddr{} }
func (testConn) TLS() *tls.ConnectionState             { return nil }
func (testConn) Dictionary() *dict.Parser              { return dict.Default }
func (testConn) Context() context.Context              { return context.Background() }
func (testConn) SetContext(context.Context)            {}
func (testConn) Connection() net.Conn                  { return nil }

// handshakeConn is testConn with Context() satisfying go-diameter's
// handshakeOK gate (see TestHandleAccumulatesIndependentApplicationsOnSharedMux),
// so a handler registered via Handle/HandleIdx actually runs without a
// real CER/CEA exchange having happened on this connection.
type handshakeConn struct{ testConn }

func (handshakeConn) Context() context.Context {
	return smpeer.NewContext(context.Background(), &smpeer.Metadata{})
}

type closeTrackingConn struct {
	testConn
	closed bool
}

func (c *closeTrackingConn) Close() { c.closed = true }

func readyManager(peers ...PeerConfig) *Manager {
	m := New(Config{Peers: peers}, discardLogger())
	for _, p := range m.peers {
		p.state, p.conn = Ready, testConn{}
	}
	return m
}

func apps(p *record, ids ...uint32) {
	for _, id := range ids {
		p.apps[id] = true
	}
}
func priority(v int) *int { return &v }

func TestSelectPeerSingleRelaySupportsAllApplications(t *testing.T) {
	m := readyManager(PeerConfig{Name: "dra-1", Address: "a"})
	apps(m.peers[0], RelayApplicationID)
	for _, app := range []uint32{16777251, 16777238, 16777255} {
		got, err := m.SelectPeer(app, "example.net")
		if err != nil || got.Name != "dra-1" || got.SelectionType != "relay" {
			t.Fatalf("app %d: got %#v, %v", app, got, err)
		}
	}
}

func TestSelectPeerRelayOrderAndFailover(t *testing.T) {
	m := readyManager(PeerConfig{Name: "dra-1", Address: "a"}, PeerConfig{Name: "dra-2", Address: "b"})
	apps(m.peers[0], RelayApplicationID)
	apps(m.peers[1], RelayApplicationID)
	got, _ := m.SelectPeer(1, "r")
	if got.Name != "dra-1" {
		t.Fatalf("got %s, want dra-1", got.Name)
	}
	m.peers[0].state = Down
	got, _ = m.SelectPeer(1, "r")
	if got.Name != "dra-2" {
		t.Fatalf("got %s, want dra-2", got.Name)
	}
}

func TestSelectPeerPriorityWithinClass(t *testing.T) {
	m := readyManager(PeerConfig{Name: "dra-1", Address: "a", Priority: priority(20)}, PeerConfig{Name: "dra-2", Address: "b", Priority: priority(10)})
	apps(m.peers[0], RelayApplicationID)
	apps(m.peers[1], RelayApplicationID)
	got, _ := m.SelectPeer(1, "r")
	if got.Name != "dra-2" {
		t.Fatalf("got %s, want dra-2", got.Name)
	}
}

func TestSelectPeerDirectBeatsRelayRegardlessOfPriority(t *testing.T) {
	m := readyManager(PeerConfig{Name: "dra", Address: "a", Priority: priority(1)}, PeerConfig{Name: "pcrf", Address: "b", Priority: priority(20)})
	apps(m.peers[0], RelayApplicationID)
	apps(m.peers[1], 16777238)
	got, _ := m.SelectPeer(16777238, "r")
	if got.Name != "pcrf" || got.SelectionType != "direct" || got.DestinationHost != "" {
		t.Fatalf("got %#v", got)
	}
	got, _ = m.SelectPeer(16777251, "r")
	if got.Name != "dra" {
		t.Fatalf("got %s, want dra", got.Name)
	}
}

func TestSelectPeerDirectPriorityAndRelayFallback(t *testing.T) {
	m := readyManager(PeerConfig{Name: "pcrf-1", Address: "a", Priority: priority(20)}, PeerConfig{Name: "pcrf-2", Address: "b", Priority: priority(10)}, PeerConfig{Name: "dra", Address: "c", Priority: priority(1)})
	apps(m.peers[0], 16777238)
	apps(m.peers[1], 16777238)
	apps(m.peers[2], RelayApplicationID)
	got, _ := m.SelectPeer(16777238, "r")
	if got.Name != "pcrf-2" {
		t.Fatalf("got %s, want pcrf-2", got.Name)
	}
	m.peers[1].state = Down
	m.peers[0].state = Down
	got, _ = m.SelectPeer(16777238, "r")
	if got.Name != "dra" || got.SelectionType != "relay" {
		t.Fatalf("got %#v", got)
	}
}

func TestSelectPeerNoRoute(t *testing.T) {
	m := readyManager(PeerConfig{Name: "other", Address: "a"})
	apps(m.peers[0], 99)
	if _, err := m.SelectPeer(16777238, "r"); err == nil {
		t.Fatal("expected no peer available error")
	}
}

func TestReportTransactionFailureInvalidatesStaleConnection(t *testing.T) {
	m := readyManager(PeerConfig{Name: "dra-1", Address: "a"})
	apps(m.peers[0], RelayApplicationID)
	conn := &closeTrackingConn{}
	m.peers[0].conn = conn
	m.ReportTransactionFailure("dra-1")
	if !conn.closed || m.peers[0].conn != nil || m.peers[0].state != Suspect {
		t.Fatalf("peer not invalidated: %+v", m.peers[0])
	}
	if _, err := m.SelectPeer(16777238, "example.net"); err == nil {
		t.Fatal("stale connection remained selectable")
	}
}

func TestSnapshotReportsPerPeerState(t *testing.T) {
	m := New(Config{Peers: []PeerConfig{
		{Name: "pcrf-1", Address: "10.0.0.1:3868", Transport: "sctp"},
		{Name: "pcrf-2", Address: "10.0.0.2:3868", Transport: "tcp"},
	}}, discardLogger())
	m.peers[0].state = Ready
	m.peers[0].originHost = "pcrf1.example.net"
	m.peers[1].state = Down
	m.peers[1].failures = 3

	got := m.Snapshot()
	if len(got) != 2 {
		t.Fatalf("Snapshot() len = %d, want 2", len(got))
	}
	if got[0].Name != "pcrf-1" || got[0].Address != "10.0.0.1:3868" || got[0].State != Ready || got[0].OriginHost != "pcrf1.example.net" {
		t.Fatalf("peer 0 = %+v", got[0])
	}
	if got[1].Name != "pcrf-2" || got[1].State != Down || got[1].Failures != 3 {
		t.Fatalf("peer 1 = %+v", got[1])
	}
}

func TestRouteLocalAddressUsesSingleRouteSelectedIP(t *testing.T) {
	addr, err := routeLocalAddress("127.0.0.1:3868")
	if err != nil {
		t.Fatalf("routeLocalAddress: %v", err)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" || port != "0" {
		t.Fatalf("got %q, want 127.0.0.1:0", addr)
	}
}

func TestEnableApplicationAdvertisesVendorSpecificApp(t *testing.T) {
	m := New(Config{}, discardLogger())
	m.EnableApplication(10415, 16777238)
	if len(m.apps) != 1 || m.apps[0].vendorID != 10415 || m.apps[0].appID != 16777238 {
		t.Fatalf("apps = %+v", m.apps)
	}
	cli := m.client(nil)
	if len(cli.VendorSpecificApplicationID) != 1 || len(cli.SupportedVendorID) != 1 {
		t.Fatalf("client() did not translate EnableApplication into AVPs: %+v", cli)
	}
}

// TestHandleAccumulatesIndependentApplicationsOnSharedMux is the Stage C
// fix-up's genuinely new proof (see
// docs/compliance/phase10d-unified-diameter-manager.md) — the actual
// mechanism that changed: two independent application packages (mirroring
// Gx and Gy) each call Handle to register their own command handler on
// ONE shared Manager, without knowing about each other's command codes.
// buildMux must install both onto the same per-connection mux, and each
// message must reach only the handler actually registered for its
// (AppID, Code, Request) — never the other application's handler, and
// never both. Dispatches directly through the constructed
// sm.StateMachine's ServeDIAM (exercising the real go-diameter dispatch
// logic buildMux's registrations feed into) rather than a live network
// round trip — CER/CEA capability advertisement (which peer supports
// which application) is SelectPeer's concern, already covered by
// TestSelectPeerDirectPriorityAndRelayFallback and friends above, and is
// unchanged by this fix-up; this test isolates the one new piece,
// multi-registrant mux construction.
func TestHandleAccumulatesIndependentApplicationsOnSharedMux(t *testing.T) {
	const appA, codeA = uint32(16777238), uint32(272) // Gx-shaped: TS 29.212's real Application-Id/CC command code
	const appB, codeB = uint32(4), uint32(272)        // Gy-shaped: RFC 4006's real Application-Id, same CC command code as Gx — deliberately, to prove routing keys on AppID too, not just Code

	m := New(Config{OriginHost: "smf.test", OriginRealm: "test", ProductName: "vectorcore-smf-test"}, discardLogger())

	gotA := make(chan *diam.Message, 1)
	gotB := make(chan *diam.Message, 1)
	m.Handle(diam.CommandIndex{AppID: appA, Code: codeA, Request: false}, diam.HandlerFunc(func(_ diam.Conn, msg *diam.Message) { gotA <- msg }))
	m.Handle(diam.CommandIndex{AppID: appB, Code: codeB, Request: false}, diam.HandlerFunc(func(_ diam.Conn, msg *diam.Message) { gotB <- msg }))

	mux := m.buildMux(nil)
	msgA := diam.NewMessage(codeA, 0, appA, 1, 1, dict.Default) // flags=0: Request bit clear, matching Request:false above
	msgB := diam.NewMessage(codeB, 0, appB, 2, 2, dict.Default)

	// go-diameter wraps every non-CER/CEA/DWR handler in a handshakeOK
	// gate (sm.go's HandleIdx) that only invokes the real handler once
	// smpeer.FromContext(conn.Context()) succeeds — i.e. once that
	// connection's CER/CEA handshake has completed. handshakeConn
	// satisfies that gate directly (skipping a real handshake, which
	// this test has no need to perform — it is testing dispatch routing,
	// not capability negotiation).
	conn := handshakeConn{testConn: testConn{}}
	mux.ServeDIAM(conn, msgA)
	mux.ServeDIAM(conn, msgB)

	select {
	case got := <-gotA:
		if got.Header.ApplicationID != appA {
			t.Fatalf("appA handler received a message for application %d, want %d", got.Header.ApplicationID, appA)
		}
	default:
		t.Fatal("appA handler was never invoked for its own registered (AppID, Code)")
	}
	select {
	case got := <-gotB:
		if got.Header.ApplicationID != appB {
			t.Fatalf("appB handler received a message for application %d, want %d", got.Header.ApplicationID, appB)
		}
	default:
		t.Fatal("appB handler was never invoked for its own registered (AppID, Code)")
	}
	if len(gotA) != 0 || len(gotB) != 0 {
		t.Fatalf("a handler was invoked more than once (cross-wiring): len(gotA)=%d len(gotB)=%d", len(gotA), len(gotB))
	}
}
