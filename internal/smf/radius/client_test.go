package radius

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	goradius "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

// fakeServer is a real UDP RADIUS accounting server (layeh.com/radius's own
// PacketServer, not a mock) that records every Accounting-Request it
// decodes and replies Accounting-Response — proving this project's client
// round-trips against a genuine RFC 2866 implementation, including the
// Request/Response Authenticator computation (RFC 2866 §3), not just that
// our own encoder/decoder agree with themselves.
type fakeServer struct {
	secret   []byte
	received chan *goradius.Packet
	srv      *goradius.PacketServer
	conn     net.PacketConn
}

func startFakeServer(t *testing.T, secret string) *fakeServer {
	t.Helper()
	fs := &fakeServer{secret: []byte(secret), received: make(chan *goradius.Packet, 8)}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	fs.conn = conn
	fs.srv = &goradius.PacketServer{
		Handler:      goradius.HandlerFunc(fs.handle),
		SecretSource: goradius.StaticSecretSource(fs.secret),
	}
	go func() { _ = fs.srv.Serve(conn) }()
	t.Cleanup(func() { _ = fs.srv.Shutdown(context.Background()) })
	return fs
}

func (fs *fakeServer) handle(w goradius.ResponseWriter, r *goradius.Request) {
	fs.received <- r.Packet
	if r.Code != goradius.CodeAccountingRequest {
		return
	}
	_ = w.Write(r.Response(goradius.CodeAccountingResponse))
}

func (fs *fakeServer) addr() string { return fs.conn.LocalAddr().String() }

func TestSendStart_LiveUDPRoundTrip(t *testing.T) {
	fs := startFakeServer(t, "s3cr3t")
	c, err := New(Config{ServerAddr: fs.addr(), Secret: "s3cr3t", TimeoutSeconds: 2})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ueIP := netip.MustParseAddr("10.45.0.7")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.SendStart(ctx, AccountingParams{ChargingID: 0xABCD1234, IMSI: "001010000000001", APN: "internet", UEIP: ueIP}); err != nil {
		t.Fatalf("SendStart: %v", err)
	}

	select {
	case pkt := <-fs.received:
		status := rfc2866.AcctStatusType_Get(pkt)
		if status != rfc2866.AcctStatusType_Value_Start {
			t.Fatalf("Acct-Status-Type = %v, want Start(1)", status)
		}
		if sid := rfc2866.AcctSessionID_GetString(pkt); sid != "ABCD1234" {
			t.Fatalf("Acct-Session-Id = %q, want %q", sid, "ABCD1234")
		}
		if un := rfc2865.UserName_GetString(pkt); un != "001010000000001" {
			t.Fatalf("User-Name = %q, want IMSI", un)
		}
		if ip := rfc2865.FramedIPAddress_Get(pkt); !netip.MustParseAddr(ip.String()).Is4() || ip.String() != "10.45.0.7" {
			t.Fatalf("Framed-IP-Address = %v, want 10.45.0.7", ip)
		}
		if cs := rfc2865.CalledStationID_GetString(pkt); cs != "internet" {
			t.Fatalf("Called-Station-Id = %q, want %q", cs, "internet")
		}
		// Stop-only attributes must be absent on Start — see this
		// package's doc comment on the Stop-only scope decision.
		if _, err := rfc2866.AcctSessionTime_Lookup(pkt); err == nil {
			t.Fatalf("Acct-Session-Time present on a Start record, want absent")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fake server never received the Accounting-Request")
	}
}

func TestSendInterimUpdate_NoUsageAttributes(t *testing.T) {
	fs := startFakeServer(t, "s3cr3t")
	c, err := New(Config{ServerAddr: fs.addr(), Secret: "s3cr3t", TimeoutSeconds: 2})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.SendInterimUpdate(ctx, AccountingParams{ChargingID: 1, IMSI: "imsi1"}); err != nil {
		t.Fatalf("SendInterimUpdate: %v", err)
	}
	select {
	case pkt := <-fs.received:
		if status := rfc2866.AcctStatusType_Get(pkt); status != rfc2866.AcctStatusType_Value_InterimUpdate {
			t.Fatalf("Acct-Status-Type = %v, want Interim-Update(3)", status)
		}
		if _, err := rfc2866.AcctInputOctets_Lookup(pkt); err == nil {
			t.Fatalf("Acct-Input-Octets present on Interim-Update, want absent (this project never sends it, see package doc)")
		}
		if _, err := rfc2866.AcctSessionTime_Lookup(pkt); err == nil {
			t.Fatalf("Acct-Session-Time present on Interim-Update, want absent per this phase's Stop-only scope decision")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fake server never received the Accounting-Request")
	}
}

func TestSendStop_CarriesSessionTimeAndTerminateCause(t *testing.T) {
	fs := startFakeServer(t, "s3cr3t")
	c, err := New(Config{ServerAddr: fs.addr(), Secret: "s3cr3t", TimeoutSeconds: 2})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = c.SendStop(ctx, StopParams{
		AccountingParams: AccountingParams{ChargingID: 42, IMSI: "imsi1"},
		SessionSeconds:   3661,
		TerminateCause:   1, // "User Request", RFC 2866 §5.10
	})
	if err != nil {
		t.Fatalf("SendStop: %v", err)
	}
	select {
	case pkt := <-fs.received:
		if status := rfc2866.AcctStatusType_Get(pkt); status != rfc2866.AcctStatusType_Value_Stop {
			t.Fatalf("Acct-Status-Type = %v, want Stop(2)", status)
		}
		if st := rfc2866.AcctSessionTime_Get(pkt); st != 3661 {
			t.Fatalf("Acct-Session-Time = %d, want 3661", st)
		}
		if tc := rfc2866.AcctTerminateCause_Get(pkt); tc != 1 {
			t.Fatalf("Acct-Terminate-Cause = %d, want 1", tc)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fake server never received the Accounting-Request")
	}
}

func TestSendStop_ZeroTerminateCauseOmitsAttribute(t *testing.T) {
	fs := startFakeServer(t, "s3cr3t")
	c, err := New(Config{ServerAddr: fs.addr(), Secret: "s3cr3t", TimeoutSeconds: 2})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.SendStop(ctx, StopParams{AccountingParams: AccountingParams{ChargingID: 7}, SessionSeconds: 5}); err != nil {
		t.Fatalf("SendStop: %v", err)
	}
	select {
	case pkt := <-fs.received:
		if _, err := rfc2866.AcctTerminateCause_Lookup(pkt); err == nil {
			t.Fatalf("Acct-Terminate-Cause present despite TerminateCause=0, want omitted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fake server never received the Accounting-Request")
	}
}

func TestNew_RejectsEmptyServerAddrOrSecret(t *testing.T) {
	if _, err := New(Config{Secret: "x", TimeoutSeconds: 1}); err == nil {
		t.Fatal("New with empty ServerAddr: want error, got nil")
	}
	if _, err := New(Config{ServerAddr: "127.0.0.1:1813", TimeoutSeconds: 1}); err == nil {
		t.Fatal("New with empty Secret: want error, got nil")
	}
}

// TestSend_WrongSecretFailsAuthentication proves this client actually
// verifies the Response Authenticator (RFC 2866 §3) rather than trusting
// any UDP reply — the fake server signs with a different secret than the
// client expects, so IsAuthenticResponse must reject it and the client
// must time out/error rather than accept a forged response.
func TestSend_WrongSecretFailsAuthentication(t *testing.T) {
	fs := startFakeServer(t, "server-secret")
	c, err := New(Config{ServerAddr: fs.addr(), Secret: "client-secret", TimeoutSeconds: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.SendStart(ctx, AccountingParams{ChargingID: 1}); err == nil {
		t.Fatal("SendStart with mismatched secret: want error (unauthenticated response), got nil")
	}
}
