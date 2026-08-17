package s5c_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/ippool"
	"vectorcore-upf/internal/smf/recovery"
	"vectorcore-upf/internal/smf/s5c"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 100}))
}

// testServer wires a real s5c.Handler onto a real UDP transport.Conn, and
// gives the test a raw UDP socket to send hand-built packets from —
// exercising the whole Stage A Phase 2 stack over the wire, not just the
// handler's Go API.
type testServer struct {
	handler *s5c.Handler
	addr    *net.UDPAddr
	raw     *net.UDPConn
}

func newTestServer(t *testing.T, poolCIDR string) *testServer {
	t.Helper()
	pool, err := ippool.New(poolCIDR)
	if err != nil {
		t.Fatalf("ippool.New: %v", err)
	}
	apns := map[string]*s5c.APN{"internet": {Name: "internet", Pool: pool}}
	dp := dataplane.NewStubProvisioner(netip.MustParseAddr("10.9.9.9"))
	rc := recovery.New(0)
	h := s5c.New(apns, netip.MustParseAddr("10.0.0.99"), rc, dp, discardLogger())

	conn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("transport.Listen: %v", err)
	}
	conn.SetHandler(h.Handle)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = conn.Serve(ctx) }()
	t.Cleanup(func() { _ = conn.Close() })
	time.Sleep(20 * time.Millisecond)

	serverAddr := conn.LocalAddr().(*net.UDPAddr)
	rawConn, err := net.DialUDP("udp4", nil, serverAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	t.Cleanup(func() { _ = rawConn.Close() })

	return &testServer{handler: h, addr: serverAddr, raw: rawConn}
}

func buildCSReq(seq uint32, imsi, apn string, pdnType uint8, sgwTEID uint32) []byte {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, TEID: 0, SequenceNumber: seq}
	sgwAddr := netip.MustParseAddr("10.1.1.1")
	raw, _ := message.Marshal(h, []*ie.IE{
		ie.NewIMSI(imsi),
		ie.NewRATType(6),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, sgwTEID, sgwAddr),
		ie.NewAPN(apn),
		ie.NewPDNType(pdnType),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	})
	return raw
}

func TestCreateSession_Accept(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28") // 13 usable addresses
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xAAAA0001)

	h, ies, err := message.Parse(s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if h.MessageType != message.MsgTypeCreateSessionResponse {
		t.Fatalf("message type = %d, want %d", h.MessageType, message.MsgTypeCreateSessionResponse)
	}
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, err=%v, want accepted", cause, err)
	}
	if h.TEID != 0xAAAA0001 {
		t.Fatalf("response header TEID = 0x%X, want 0xAAAA0001 (rule C4)", h.TEID)
	}
	paaIE := ie.FindFirst(ies, ie.TypePAA)
	if paaIE == nil {
		t.Fatal("response missing PAA")
	}
	paa, err := paaIE.PAAValue()
	if err != nil || !paa.IPv4.IsValid() {
		t.Fatalf("PAA decode: %+v, %v", paa, err)
	}
	if !netip.MustParsePrefix("10.45.0.0/28").Contains(paa.IPv4) {
		t.Fatalf("allocated IP %s not in configured pool", paa.IPv4)
	}
	bc := ie.FindFirst(ies, ie.TypeBearerContext)
	if bc == nil {
		t.Fatal("response missing Bearer Context Created")
	}
	children, _ := bc.ChildIEs()
	if ie.FindInstance(children, ie.TypeFTEID, 2) == nil {
		t.Fatal("Bearer Context Created missing S5/S8-U PGW F-TEID (instance 2)")
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatalf("Sessions().Len() = %d, want 1", s.handler.Sessions().Len())
	}
}

func TestCreateSession_UnknownAPNRejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28")
	raw := buildCSReq(1, "001010000000001", "does-not-exist", ie.PDNTypeIPv4, 1)
	_, ies, _ := message.Parse(s.sendRecvRaw(t, raw))
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseMissingOrUnknownAPN {
		t.Fatalf("cause = %d, err=%v, want %d (Missing or unknown APN)", cause, err, ie.CauseMissingOrUnknownAPN)
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatalf("Sessions().Len() = %d, want 0 (rejected request must not create a session)", s.handler.Sessions().Len())
	}
}

func TestCreateSession_NonIPv4PDNTypeRejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28")
	for _, pdnType := range []uint8{ie.PDNTypeIPv6, ie.PDNTypeIPv4v6, ie.PDNTypeNonIP} {
		raw := buildCSReq(uint32(pdnType), "001010000000001", "internet", pdnType, 1)
		_, ies, _ := message.Parse(s.sendRecvRaw(t, raw))
		cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
		if err != nil || cause != ie.CausePreferredPDNTypeNotSupported {
			t.Fatalf("pdn_type=%d: cause = %d, err=%v, want %d", pdnType, cause, err, ie.CausePreferredPDNTypeNotSupported)
		}
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatalf("Sessions().Len() = %d, want 0", s.handler.Sessions().Len())
	}
}

// Rule C8: a new Create Session Request for an IMSI with an existing
// active session must tear down the old session (release its IP, TEID)
// before establishing the new one — no silent overwrite.
func TestCreateSession_ReAttachTearsDownPriorSession(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/30") // 1 usable address — proves the old IP is actually released, not leaked
	imsi := "001010000000001"

	_, ies1, _ := message.Parse(s.sendRecvRaw(t, buildCSReq(1, imsi, "internet", ie.PDNTypeIPv4, 0x1111)))
	cause1, _ := ie.FindFirst(ies1, ie.TypeCause).CauseValue()
	if cause1 != ie.CauseRequestAccepted {
		t.Fatalf("first attach cause = %d, want accepted", cause1)
	}
	firstIP, _ := ie.FindFirst(ies1, ie.TypePAA).PAAValue()

	// Re-attach with a different SGW TEID (simulating a new MME/SGW
	// control-plane session for the same subscriber).
	_, ies2, _ := message.Parse(s.sendRecvRaw(t, buildCSReq(2, imsi, "internet", ie.PDNTypeIPv4, 0x2222)))
	cause2, err := ie.FindFirst(ies2, ie.TypeCause).CauseValue()
	if err != nil || cause2 != ie.CauseRequestAccepted {
		t.Fatalf("re-attach cause = %d, err=%v, want accepted (the single-address pool must have been freed by C8 teardown)", cause2, err)
	}
	secondIP, _ := ie.FindFirst(ies2, ie.TypePAA).PAAValue()
	if secondIP.IPv4 != firstIP.IPv4 {
		t.Fatalf("re-attach got a different IP (%s) than the freed one (%s) in a /30 pool with only one usable address", secondIP.IPv4, firstIP.IPv4)
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatalf("Sessions().Len() = %d, want 1 (old session replaced, not duplicated)", s.handler.Sessions().Len())
	}
}

func TestModifyBearer_KnownSessionAccepted(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28")
	imsi := "001010000000001"
	_, csIEs, _ := message.Parse(s.sendRecvRaw(t, buildCSReq(1, imsi, "internet", ie.PDNTypeIPv4, 0xAAAA)))
	pgwFTEID, _ := ie.FindInstance(csIEs, ie.TypeFTEID, 1).FTEIDValue() // our own TEID, allocated in the response

	mbHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: pgwFTEID.TEID, SequenceNumber: 2}
	mbRaw, _ := message.Marshal(mbHdr, nil)
	h, ies, _ := message.Parse(s.sendRecvRaw(t, mbRaw))
	if h.MessageType != message.MsgTypeModifyBearerResponse {
		t.Fatalf("message type = %d, want %d", h.MessageType, message.MsgTypeModifyBearerResponse)
	}
	if h.TEID != 0xAAAA {
		t.Fatalf("response header TEID = 0x%X, want 0xAAAA (SGW's control TEID, rule C4)", h.TEID)
	}
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, err=%v, want accepted", cause, err)
	}
}

func TestModifyBearer_UnknownSessionContextNotFound(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28")
	mbHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 0xDEADBEEF, SequenceNumber: 1}
	mbRaw, _ := message.Marshal(mbHdr, nil)
	_, ies, _ := message.Parse(s.sendRecvRaw(t, mbRaw))
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseContextNotFound {
		t.Fatalf("cause = %d, err=%v, want %d (Context Not Found)", cause, err, ie.CauseContextNotFound)
	}
}

// Delete Session must release all local state — including the IP lease,
// verified here by re-allocating from a single-address pool afterward.
func TestDeleteSession_ReleasesAllState(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/30") // 1 usable address
	imsi := "001010000000001"
	_, csIEs, _ := message.Parse(s.sendRecvRaw(t, buildCSReq(1, imsi, "internet", ie.PDNTypeIPv4, 0xAAAA)))
	pgwFTEID, _ := ie.FindInstance(csIEs, ie.TypeFTEID, 1).FTEIDValue()

	dsHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: pgwFTEID.TEID, SequenceNumber: 2}
	dsRaw, _ := message.Marshal(dsHdr, []*ie.IE{ie.NewEBI(5)})
	h, ies, _ := message.Parse(s.sendRecvRaw(t, dsRaw))
	if h.MessageType != message.MsgTypeDeleteSessionResponse {
		t.Fatalf("message type = %d, want %d", h.MessageType, message.MsgTypeDeleteSessionResponse)
	}
	if h.TEID != 0xAAAA {
		t.Fatalf("response header TEID = 0x%X, want 0xAAAA", h.TEID)
	}
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, err=%v, want accepted", cause, err)
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatalf("Sessions().Len() = %d, want 0 after Delete Session", s.handler.Sessions().Len())
	}

	// The pool had exactly one usable address; a new Create Session must
	// succeed, proving Delete Session actually released the IP lease.
	_, ies2, _ := message.Parse(s.sendRecvRaw(t, buildCSReq(3, "001010000000002", "internet", ie.PDNTypeIPv4, 0xBBBB)))
	cause2, err := ie.FindFirst(ies2, ie.TypeCause).CauseValue()
	if err != nil || cause2 != ie.CauseRequestAccepted {
		t.Fatalf("cause after Delete Session freed the only address = %d, err=%v, want accepted", cause2, err)
	}
}

func TestDeleteSession_UnknownSessionContextNotFound(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28")
	dsHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: 0xDEADBEEF, SequenceNumber: 1}
	dsRaw, _ := message.Marshal(dsHdr, nil)
	_, ies, _ := message.Parse(s.sendRecvRaw(t, dsRaw))
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseContextNotFound {
		t.Fatalf("cause = %d, err=%v, want %d", cause, err, ie.CauseContextNotFound)
	}
}

// sendRecvRaw is a thin wrapper returning just the raw response bytes,
// for call sites that parse via message.Parse themselves.
func (s *testServer) sendRecvRaw(t *testing.T, raw []byte) []byte {
	t.Helper()
	if _, err := s.raw.Write(raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 2048)
	_ = s.raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := s.raw.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}
