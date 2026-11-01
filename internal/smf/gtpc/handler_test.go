package gtpc_test

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/transport"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/ippool"
	"vectorcore-upf/internal/smf/recovery"
	"vectorcore-upf/internal/smf/s6b"
	"vectorcore-upf/internal/smf/session"
	"vectorcore-upf/internal/smf/teid"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(discardWriter{}, nil))
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

type testServer struct {
	handler *gtpc.Handler
	addr    *net.UDPAddr
	raw     *net.UDPConn
}

func (s *testServer) sendRecvRaw(t *testing.T, raw []byte) []byte {
	t.Helper()
	if _, err := s.raw.Write(raw); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 2048)
	_ = s.raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := s.raw.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return buf[:n]
}

// newTestServer starts a real gtpc.Handler on a real UDP transport.Conn —
// every access type this fix-up merged (S5/S8-C, S2b, S2a) is registered
// on the SAME conn, proving the "one shared listener, dispatch by
// declared peer Interface Type" architecture directly, not simulated.
func newTestServer(t *testing.T, poolCIDR string, apn *gtpc.APN, s2bEnabled, s2aEnabled bool) *testServer {
	t.Helper()
	return newTestServerAPNs(t, poolCIDR, []*gtpc.APN{apn}, s2bEnabled, s2aEnabled)
}

// newTestServerAPNs is newTestServer with several APNs, each given its own
// pool over poolCIDR.
func newTestServerAPNs(t *testing.T, poolCIDR string, apnList []*gtpc.APN, s2bEnabled, s2aEnabled bool) *testServer {
	t.Helper()
	return newTestServerFull(t, poolCIDR, apnList, dataplane.NewStubProvisioner(testUPFAddr), s2bEnabled, s2aEnabled)
}

// testUPFAddr is the UPF S5/S8-U address the stub provisioner advertises.
var testUPFAddr = netip.MustParseAddr("10.9.9.9")

// newTestServerWith is newTestServerAPNs (S5/S8-C only) with a
// caller-supplied provisioner, so a test can inspect it.
func newTestServerWith(t *testing.T, poolCIDR string, apnList []*gtpc.APN, dp dataplane.Provisioner) *testServer {
	t.Helper()
	return newTestServerFull(t, poolCIDR, apnList, dp, false, false)
}

func newTestServerFull(t *testing.T, poolCIDR string, apnList []*gtpc.APN, dp dataplane.Provisioner, s2bEnabled, s2aEnabled bool) *testServer {
	t.Helper()
	return newTestServerS6b(t, poolCIDR, apnList, dp, nil, s2bEnabled, s2aEnabled)
}

// newTestServerS6b is newTestServerFull with an S6b client (nil: none).
func newTestServerS6b(t *testing.T, poolCIDR string, apnList []*gtpc.APN, dp dataplane.Provisioner, s6bClient *s6b.Client, s2bEnabled, s2aEnabled bool) *testServer {
	t.Helper()
	apns := make(map[string]*gtpc.APN, len(apnList))
	for _, apn := range apnList {
		pool, err := ippool.New(poolCIDR)
		if err != nil {
			t.Fatalf("ippool.New: %v", err)
		}
		apn.Pool = pool
		apns[apn.Name] = apn
	}
	rc := recovery.New(0)
	h := gtpc.New(session.NewManager(), teid.NewAllocator(), apns, netip.MustParseAddr("10.0.0.99"), rc, dp, s6bClient, []gtpc.AccessConfig{
		gtpc.S5S8AccessConfig(true),
		gtpc.S2BAccessConfig(s2bEnabled),
		gtpc.S2AAccessConfig(s2aEnabled),
	}, discardLogger())

	conn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("transport.Listen: %v", err)
	}
	h.SetConn(conn)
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

func buildCSReq(seq uint32, imsi, apn string, pdnType uint8, peerTEID uint32, peerIFType uint8) []byte {
	return buildCSReqEBI(seq, imsi, apn, pdnType, peerTEID, peerIFType, 5)
}

func buildCSReqEBI(seq uint32, imsi, apn string, pdnType uint8, peerTEID uint32, peerIFType uint8, ebi uint8) []byte {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, TEID: 0, SequenceNumber: seq}
	peerAddr := netip.MustParseAddr("10.1.1.1")
	raw, _ := message.Marshal(h, []*ie.IE{
		ie.NewIMSI(imsi),
		ie.NewRATType(6),
		ie.NewFTEID(0, peerIFType, peerTEID, peerAddr),
		ie.NewAPN(apn),
		ie.NewPDNType(pdnType),
		ie.NewBearerContext(0, ie.NewEBI(ebi), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	})
	return raw
}

func acceptedCause(t *testing.T, raw []byte) (uint8, []*ie.IE) {
	t.Helper()
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil {
		t.Fatalf("CauseValue: %v", err)
	}
	return cause, ies
}

// TestCreateSession_S5S8Accepted proves the baseline S5/S8-C path still
// works end to end after the s5c/s2b/s2a -> gtpc consolidation.
func TestCreateSession_S5S8Accepted(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	// S5/S8-C response carries a PGW F-TEID at instance 1 with
	// IFTypeS5S8CPGW, and the Bearer Context carries a Charging Id IE
	// (AccessConfig.SupportsChargingIDInResponse) — both S5/S8-C-only.
	pgwF := ie.FindInstance(ies, ie.TypeFTEID, 1)
	if pgwF == nil {
		t.Fatal("response missing PGW F-TEID (instance 1)")
	}
	v, err := pgwF.FTEIDValue()
	if err != nil || v.IntfType != ie.IFTypeS5S8CPGW {
		t.Fatalf("PGW F-TEID interface type = %v (err=%v), want IFTypeS5S8CPGW", v, err)
	}
	bc := ie.FindFirst(ies, ie.TypeBearerContext)
	if bc == nil {
		t.Fatal("response missing Bearer Context")
	}
	children, _ := bc.ChildIEs()
	if ie.FindFirst(children, ie.TypeChargingID) == nil {
		t.Fatal("S5/S8-C response Bearer Context missing Charging Id IE")
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatalf("Sessions().Len() = %d, want 1", s.handler.Sessions().Len())
	}
}

// TestCreateSession_S2bAcceptedWhenEnabled proves S2b-declared traffic
// (IFTypeS2BePDGGTPC) arriving on the SAME shared conn as S5/S8-C is
// correctly dispatched and accepted when s2b is enabled, and that its
// response uses S2b's own Interface Type values and carries a Charging Id
// IE — TS 29.274 Table 7.2.2-2: "Charging Id | CO | This IE shall be
// included on the S2a/S2b interface for ... Attach with GTP on S2b"
// (audit M-2 turned on AccessConfig.SupportsChargingIDInResponse for S2b;
// vectorcore-ePDG ignores IEs it does not read).
func TestCreateSession_S2bAcceptedWhenEnabled(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, true, false)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xBBBB0001, ie.IFTypeS2BePDGGTPC)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	pgwF := ie.FindInstance(ies, ie.TypeFTEID, 1)
	if pgwF == nil {
		t.Fatal("response missing PGW F-TEID (instance 1)")
	}
	v, err := pgwF.FTEIDValue()
	if err != nil || v.IntfType != ie.IFTypeS2BPGWGTPC {
		t.Fatalf("PGW F-TEID interface type = %v (err=%v), want IFTypeS2BPGWGTPC", v, err)
	}
	bc := ie.FindFirst(ies, ie.TypeBearerContext)
	children, _ := bc.ChildIEs()
	if ie.FindFirst(children, ie.TypeChargingID) == nil {
		t.Fatal("S2b response Bearer Context missing its Charging Id IE")
	}
}

// TestCreateSession_S2aAcceptedWhenEnabled mirrors the S2b test above for
// S2a (IFTypeS2ATWANGTPC), on the same shared conn.
func TestCreateSession_S2aAcceptedWhenEnabled(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, true)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xCCCC0001, ie.IFTypeS2ATWANGTPC)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	pgwF := ie.FindInstance(ies, ie.TypeFTEID, 1)
	v, err := pgwF.FTEIDValue()
	if err != nil || v.IntfType != ie.IFTypeS2APGWGTPC {
		t.Fatalf("PGW F-TEID interface type = %v (err=%v), want IFTypeS2APGWGTPC", v, err)
	}
}

// TestCreateSession_DisabledAccessTypeRejected proves that traffic
// declaring an access type whose AccessConfig.Enabled is false is
// rejected outright rather than silently handled with the wrong rules —
// even though it arrives on the exact same shared socket S5/S8-C uses.
func TestCreateSession_DisabledAccessTypeRejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false) // s2b, s2a both disabled
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xBBBB0001, ie.IFTypeS2BePDGGTPC)
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestRejected {
		t.Fatalf("cause = %d, want CauseRequestRejected (94) for a disabled access type", cause)
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatal("a rejected disabled-access-type request must not create a session")
	}
}

// TestCreateSession_UnrecognizedInterfaceTypeRejected proves an entirely
// unrecognized peer Interface Type value (not S5/S8-C, S2b, or S2a at
// all) is rejected the same way.
func TestCreateSession_UnrecognizedInterfaceTypeRejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, true, true)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xDDDD0001, 200) // not a real Interface Type value
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestRejected {
		t.Fatalf("cause = %d, want CauseRequestRejected (94)", cause)
	}
}

// TestCreateSession_CrossAccessTypeCoexistLive is the fix-up's core
// end-to-end proof at the Handler level (session_test.go proves it at
// the Manager level directly): the same IMSI attaching via S5/S8-C then
// S2b then S2a — all on the same shared socket — must produce three
// live, simultaneously-accepted sessions, none evicting another, per TS
// 29.274 §7.2.1's [IMSI, EPS Bearer ID, Interface type] collision key.
func TestCreateSession_CrossAccessTypeCoexistLive(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, true, true)
	imsi := "001010000000001"

	cases := []struct {
		name     string
		ifType   uint8
		peerTEID uint32
	}{
		{"S5/S8-C", ie.IFTypeS5S8CSGW, 0xAAAA0001},
		{"S2b", ie.IFTypeS2BePDGGTPC, 0xBBBB0001},
		{"S2a", ie.IFTypeS2ATWANGTPC, 0xCCCC0001},
	}
	for i, c := range cases {
		raw := buildCSReq(uint32(i+1), imsi, "internet", ie.PDNTypeIPv4, c.peerTEID, c.ifType)
		cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw))
		if cause != ie.CauseRequestAccepted {
			t.Fatalf("%s: cause = %d, want accepted (must not be evicted by a prior different-access-type attach for the same IMSI)", c.name, cause)
		}
	}
	if s.handler.Sessions().Len() != 3 {
		t.Fatalf("Sessions().Len() = %d, want 3 — one live session per access type for the same IMSI", s.handler.Sessions().Len())
	}
}

// TestCreateSession_SameAccessTypeReattachEvicts proves the other half of
// the collision-key fix: a second Create Session for the same
// [IMSI, AccessType, EBI] triplet (both requests use EBI 5) still evicts
// the prior one — only cross-access-type and different-EBI eviction were
// wrong.
func TestCreateSession_SameAccessTypeReattachEvicts(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/30", &gtpc.APN{Name: "internet"}, false, false) // one usable address
	imsi := "001010000000001"
	raw1 := buildCSReq(1, imsi, "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	if cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw1)); cause != ie.CauseRequestAccepted {
		t.Fatalf("first attach: cause = %d, want accepted", cause)
	}
	raw2 := buildCSReq(2, imsi, "internet", ie.PDNTypeIPv4, 0xAAAA0002, ie.IFTypeS5S8CSGW)
	if cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw2)); cause != ie.CauseRequestAccepted {
		t.Fatalf("re-attach: cause = %d, want accepted (single-address pool proves the prior same-access-type session was evicted, freeing its IP)", cause)
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatalf("Sessions().Len() = %d, want 1 (re-attach replaces, not adds)", s.handler.Sessions().Len())
	}
}

// smfControlTEID extracts the SMF's own control TEID (response instance 1,
// the F-TEID TS 29.274 calls "PGW S5/S8-C F-TEID") from an accepted
// Create Session Response.
func smfControlTEID(t *testing.T, ies []*ie.IE) uint32 {
	t.Helper()
	f, err := ie.FindInstance(ies, ie.TypeFTEID, 1).FTEIDValue()
	if err != nil {
		t.Fatalf("PGW F-TEID: %v", err)
	}
	return f.TEID
}

// TestCreateSession_SecondPDNSameAccessTypeCoexists is
// c1-multi-pdn-collision-key-fix.md's end-to-end proof: one UE opening
// "internet" (EBI 5) and then "ims" (EBI 6) through the same SGW — the
// normal VoLTE case, vectorcore-sgw forwarding each PDN's MME-assigned EBI
// verbatim — gets two independent PDN connections. Deleting one must leave
// the other fully addressable.
func TestCreateSession_SecondPDNSameAccessTypeCoexists(t *testing.T) {
	s := newTestServerAPNs(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}, {Name: "ims"}}, false, false)
	imsi := "001010000000001"

	cause, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReqEBI(1, imsi, "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW, 5)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("internet: cause = %d, want accepted", cause)
	}
	internetTEID := smfControlTEID(t, ies)
	cause, ies = acceptedCause(t, s.sendRecvRaw(t, buildCSReqEBI(2, imsi, "ims", ie.PDNTypeIPv4, 0xAAAA0002, ie.IFTypeS5S8CSGW, 6)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("ims: cause = %d, want accepted", cause)
	}
	imsTEID := smfControlTEID(t, ies)

	if s.handler.Sessions().Len() != 2 {
		t.Fatalf("Sessions().Len() = %d, want 2 — a second APN on the same access type must not evict the first", s.handler.Sessions().Len())
	}
	if internetTEID == imsTEID {
		t.Fatalf("both PDN connections share control TEID %#x", internetTEID)
	}
	if sess, ok := s.handler.Sessions().GetByTEID(internetTEID); !ok || sess.APN != "internet" || sess.DefaultEBI != 5 {
		t.Fatalf("internet session = %+v,%v, want APN internet on EBI 5", sess, ok)
	}

	dsRaw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: imsTEID, SequenceNumber: 3}, nil)
	if cause, _ := acceptedCause(t, s.sendRecvRaw(t, dsRaw)); cause != ie.CauseRequestAccepted {
		t.Fatalf("Delete Session (ims): cause = %d, want accepted", cause)
	}
	if s.handler.Sessions().Len() != 1 {
		t.Fatalf("Sessions().Len() = %d, want 1 after deleting ims", s.handler.Sessions().Len())
	}
	mbRaw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: internetTEID, SequenceNumber: 4}, nil)
	if cause, _ := acceptedCause(t, s.sendRecvRaw(t, mbRaw)); cause != ie.CauseRequestAccepted {
		t.Fatalf("Modify Bearer (internet) after deleting ims: cause = %d, want accepted — internet must survive", cause)
	}
}

// TestCreateSession_DedicatedBearerEBICollisionRemovesBearerOnly covers TS
// 29.274 §7.2.1's second PGW collision case: a new Create Session Request
// whose EBI matches an existing PDN connection's *dedicated* bearer deletes
// only that dedicated bearer context, not the PDN connection.
func TestCreateSession_DedicatedBearerEBICollisionRemovesBearerOnly(t *testing.T) {
	s := newTestServerAPNs(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}, {Name: "ims"}}, false, false)
	imsi := "001010000000001"

	_, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReqEBI(1, imsi, "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW, 5)))
	internet, ok := s.handler.Sessions().GetByTEID(smfControlTEID(t, ies))
	if !ok {
		t.Fatal("internet session not found")
	}
	if !s.handler.Sessions().PutDedicatedBearer(internet, session.DedicatedBearer{EBI: 6, Slot: 1, QCI: 1}) {
		t.Fatal("PutDedicatedBearer = false")
	}

	cause, _ := acceptedCause(t, s.sendRecvRaw(t, buildCSReqEBI(2, imsi, "ims", ie.PDNTypeIPv4, 0xAAAA0002, ie.IFTypeS5S8CSGW, 6)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("ims on EBI 6: cause = %d, want accepted", cause)
	}
	if s.handler.Sessions().Len() != 2 {
		t.Fatalf("Sessions().Len() = %d, want 2 — the PDN connection owning the colliding dedicated bearer must survive", s.handler.Sessions().Len())
	}
	if db, ok := s.handler.Sessions().DedicatedBearer(internet, 6); ok {
		t.Fatalf("internet's dedicated bearer = %+v, want none — it collided with the new EBI 6", db)
	}
	if got, ok := s.handler.Sessions().Get(imsi, session.AccessTypeS5S8, 6); !ok || got.APN != "ims" {
		t.Fatalf("Get(EBI 6) = %+v,%v, want the new ims session", got, ok)
	}
}

func TestCreateSession_UnknownAPNRejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	raw := buildCSReq(1, "001010000000001", "other-apn", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseMissingOrUnknownAPN {
		t.Fatalf("cause = %d, want CauseMissingOrUnknownAPN", cause)
	}
}

func TestCreateSession_NonIPv4Rejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv6, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CausePreferredPDNTypeNotSupported {
		t.Fatalf("cause = %d, want CausePreferredPDNTypeNotSupported", cause)
	}
}

func TestCreateSession_PoolExhaustedRejected(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/30", &gtpc.APN{Name: "internet"}, false, false) // one usable address
	raw1 := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	if cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw1)); cause != ie.CauseRequestAccepted {
		t.Fatal("first attach should succeed")
	}
	raw2 := buildCSReq(2, "001010000000002", "internet", ie.PDNTypeIPv4, 0xAAAA0002, ie.IFTypeS5S8CSGW)
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw2))
	if cause != ie.CauseAllDynamicAddressesOccupied {
		t.Fatalf("cause = %d, want CauseAllDynamicAddressesOccupied", cause)
	}
}

func TestEcho_AnswersRegardlessOfAccessType(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, true, true)
	h := message.Header{Version: 2, HasTEID: false, MessageType: message.MsgTypeEchoRequest, SequenceNumber: 1}
	raw, _ := message.Marshal(h, []*ie.IE{ie.NewRecovery(0)})
	respRaw := s.sendRecvRaw(t, raw)
	_, ies, err := message.Parse(respRaw)
	if err != nil {
		t.Fatalf("Parse Echo Response: %v", err)
	}
	if ie.FindFirst(ies, ie.TypeRecovery) == nil {
		t.Fatal("Echo Response missing Recovery IE")
	}
}

func TestDeleteSession_UnknownTEIDContextNotFound(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	dsHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: 0xFFFFFFFF, SequenceNumber: 1}
	raw, _ := message.Marshal(dsHdr, nil)
	_, ies, err := message.Parse(s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cause, _ := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if cause != ie.CauseContextNotFound {
		t.Fatalf("cause = %d, want CauseContextNotFound", cause)
	}
}

func TestCreateThenDeleteSession_S5S8FullCycle(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	_, ies, err := message.Parse(s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatalf("Parse Create Session Response: %v", err)
	}
	pgwF, _ := ie.FindInstance(ies, ie.TypeFTEID, 1).FTEIDValue()

	dsHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: pgwF.TEID, SequenceNumber: 2}
	dsRaw, _ := message.Marshal(dsHdr, nil)
	_, dsIEs, err := message.Parse(s.sendRecvRaw(t, dsRaw))
	if err != nil {
		t.Fatalf("Parse Delete Session Response: %v", err)
	}
	cause, _ := ie.FindFirst(dsIEs, ie.TypeCause).CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Delete Session cause = %d, want accepted", cause)
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatalf("Sessions().Len() = %d, want 0 after Delete Session", s.handler.Sessions().Len())
	}
}

func TestModifyBearer_KnownSessionReaffirmed(t *testing.T) {
	s := newTestServer(t, "10.45.0.0/28", &gtpc.APN{Name: "internet"}, false, false)
	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	_, ies, err := message.Parse(s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatalf("Parse Create Session Response: %v", err)
	}
	pgwF, _ := ie.FindInstance(ies, ie.TypeFTEID, 1).FTEIDValue()

	mbHdr := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: pgwF.TEID, SequenceNumber: 2}
	mbRaw, _ := message.Marshal(mbHdr, nil)
	_, mbIEs, err := message.Parse(s.sendRecvRaw(t, mbRaw))
	if err != nil {
		t.Fatalf("Parse Modify Bearer Response: %v", err)
	}
	cause, _ := ie.FindFirst(mbIEs, ie.TypeCause).CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Modify Bearer cause = %d, want accepted", cause)
	}
}
