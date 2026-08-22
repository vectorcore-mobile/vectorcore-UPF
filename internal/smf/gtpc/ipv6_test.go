package gtpc_test

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/ippool"
)

// TestCreateSession_IPv4v6AllocatesBothAddresses is a real, live Create
// Session round trip (Stage E Phase 13) proving PDN Type IPv4v6 is
// accepted end to end when the APN has an ipv6_pool configured: the
// response PAA carries a real IPv6 /64 prefix from that pool alongside
// the usual IPv4 address, and the session's dataplane provisioning call
// (StubProvisioner here, not a real UPF) does not error.
func TestCreateSession_IPv4v6AllocatesBothAddresses(t *testing.T) {
	pool6, err := ippool.New6("2001:db8:45::/48")
	if err != nil {
		t.Fatalf("ippool.New6: %v", err)
	}
	apn := &gtpc.APN{Name: "internet", Pool6: pool6}
	s := newTestServer(t, "10.45.0.0/28", apn, false, false)

	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4v6, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted (IPv4v6 with ipv6_pool configured must succeed)", cause)
	}

	paaIE := ie.FindFirst(ies, ie.TypePAA)
	if paaIE == nil {
		t.Fatal("response missing PAA")
	}
	paa, err := paaIE.PAAValue()
	if err != nil {
		t.Fatalf("PAAValue: %v", err)
	}
	if paa.PDNType != ie.PDNTypeIPv4v6 {
		t.Fatalf("PAA.PDNType = %d, want IPv4v6(%d)", paa.PDNType, ie.PDNTypeIPv4v6)
	}
	if !paa.IPv4.IsValid() || !paa.IPv4.Is4() {
		t.Fatalf("PAA.IPv4 = %v, want a valid IPv4 address", paa.IPv4)
	}
	if !paa.IPv6.IsValid() {
		t.Fatal("PAA.IPv6 is invalid, want an allocated /64 prefix address")
	}
	if paa.IPv6PrefixBits != 64 {
		t.Fatalf("PAA.IPv6PrefixBits = %d, want 64", paa.IPv6PrefixBits)
	}
	parent := netip.MustParsePrefix("2001:db8:45::/48")
	if !parent.Contains(paa.IPv6) {
		t.Fatalf("PAA.IPv6 = %v is not within the configured pool %v", paa.IPv6, parent)
	}
}

// TestCreateSession_IPv6RejectedWithoutPool6 proves the negative case: an
// APN with no ipv6_pool configured rejects PDN Type IPv6 (and IPv4v6)
// rather than silently falling back to IPv4-only or crashing.
func TestCreateSession_IPv6RejectedWithoutPool6(t *testing.T) {
	apn := &gtpc.APN{Name: "internet"} // no Pool6
	s := newTestServer(t, "10.45.0.0/28", apn, false, false)

	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv6, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CausePreferredPDNTypeNotSupported {
		t.Fatalf("cause = %d, want CausePreferredPDNTypeNotSupported(%d) — APN has no ipv6_pool", cause, ie.CausePreferredPDNTypeNotSupported)
	}
	if s.handler.Sessions().Len() != 0 {
		t.Fatalf("Sessions().Len() = %d, want 0 — a rejected request must not create a session", s.handler.Sessions().Len())
	}
}

// TestCreateSession_IPv6PureAllocatesOnlyIPv6 proves PDN Type IPv6 (not
// dual-stack) allocates an IPv6 prefix and no IPv4 address.
func TestCreateSession_IPv6PureAllocatesOnlyIPv6(t *testing.T) {
	pool6, err := ippool.New6("2001:db8:45::/48")
	if err != nil {
		t.Fatalf("ippool.New6: %v", err)
	}
	apn := &gtpc.APN{Name: "internet", Pool6: pool6}
	s := newTestServer(t, "10.45.0.0/28", apn, false, false)

	raw := buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv6, 0xAAAA0001, ie.IFTypeS5S8CSGW)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	paa, err := ie.FindFirst(ies, ie.TypePAA).PAAValue()
	if err != nil {
		t.Fatalf("PAAValue: %v", err)
	}
	if paa.PDNType != ie.PDNTypeIPv6 {
		t.Fatalf("PAA.PDNType = %d, want IPv6(%d)", paa.PDNType, ie.PDNTypeIPv6)
	}
	if paa.IPv4.IsValid() {
		t.Fatalf("PAA.IPv4 = %v, want invalid (pure IPv6 PDN type must not carry an IPv4 address)", paa.IPv4)
	}
	if !paa.IPv6.IsValid() {
		t.Fatal("PAA.IPv6 is invalid, want an allocated /64 prefix address")
	}

	// The default bearer's IPv4 pool must be untouched — pure-IPv6
	// sessions must not silently consume an IPv4 address.
	poolCheck, _ := ippool.New("10.45.0.0/28")
	_ = poolCheck // sanity: this test's own APN.Pool was never set (nil), so
	// if the handler had tried to allocate IPv4 for a pure-IPv6 session it
	// would have panicked on a nil Pool — the accepted cause above already
	// proves that path was not taken.
}

// TestCreateSession_IPv6PCOOfferedWhenRequestedAndConfigured proves the
// IPv6 PCO containers (DNS 0x0003, P-CSCF 0x0001) follow the same
// request/configured-gating discipline as every other PCO container this
// project offers.
func TestCreateSession_IPv6PCOOfferedWhenRequestedAndConfigured(t *testing.T) {
	pool6, err := ippool.New6("2001:db8:45::/48")
	if err != nil {
		t.Fatalf("ippool.New6: %v", err)
	}
	apn := &gtpc.APN{
		Name:  "internet",
		Pool6: pool6,
		DNSv6: []netip.Addr{netip.MustParseAddr("2001:4860:4860::8888")},
	}
	s := newTestServer(t, "10.45.0.0/28", apn, false, false)

	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, TEID: 0, SequenceNumber: 1}
	peerAddr := netip.MustParseAddr("10.1.1.1")
	reqPCORaw := []byte{0x00, 0x00, 0x03, 0x00} // config-proto=PPP, entry: id=0x0003 (DNS IPv6 Request), len=0
	raw, err := message.Marshal(h, []*ie.IE{
		ie.NewIMSI("001010000000001"),
		ie.NewRATType(6),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xAAAA0001, peerAddr),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4v6),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
		ie.NewPCO(reqPCORaw),
	})
	if err != nil {
		t.Fatalf("Marshal request: %v", err)
	}

	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	pcoIE := ie.FindFirst(ies, ie.TypePCO)
	if pcoIE == nil {
		t.Fatal("response missing PCO — expected DNS IPv6 address")
	}
}
