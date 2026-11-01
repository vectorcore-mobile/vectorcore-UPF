package message_test

import (
	"errors"
	"net/netip"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
)

func buildMinimalCSReq(seq uint32) ([]byte, error) {
	h := message.Header{
		Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest,
		TEID: 0, SequenceNumber: seq,
	}
	sgwAddr := netip.MustParseAddr("10.0.0.1")
	ies := []*ie.IE{
		ie.NewIMSI("001010000000001"),
		ie.NewRATType(6), // EUTRAN, per Table 8.17-1 — value itself not asserted by this phase's logic
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xAAAA0001, sgwAddr),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	}
	return message.Marshal(h, ies)
}

func TestParseCreateSessionRequest_MinimalValid(t *testing.T) {
	raw, err := buildMinimalCSReq(1)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	h, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	req, err := message.ParseCreateSessionRequest(h, ies)
	if err != nil {
		t.Fatalf("ParseCreateSessionRequest: %v", err)
	}
	imsi, _ := req.IMSI.IMSIValue()
	if imsi != "001010000000001" {
		t.Fatalf("IMSI = %q", imsi)
	}
	if len(req.BearerContexts) != 1 {
		t.Fatalf("BearerContexts = %d, want 1", len(req.BearerContexts))
	}
}

func TestParseCreateSessionRequest_MissingIMSI(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, SequenceNumber: 1}
	ies := []*ie.IE{
		ie.NewRATType(6),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 1, netip.MustParseAddr("10.0.0.1")),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	}
	_, err := message.ParseCreateSessionRequest(h, ies)
	var missing *message.MissingIEError
	if !errors.As(err, &missing) || missing.IEType != ie.TypeIMSI {
		t.Fatalf("expected MissingIEError{IMSI}, got %v", err)
	}
}

func TestParseCreateSessionRequest_MissingBearerQoS(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, SequenceNumber: 1}
	ies := []*ie.IE{
		ie.NewIMSI("001010000000001"),
		ie.NewRATType(6),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 1, netip.MustParseAddr("10.0.0.1")),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5)), // no Bearer QoS — M per Table 7.2.1-2
	}
	_, err := message.ParseCreateSessionRequest(h, ies)
	var missing *message.MissingIEError
	if !errors.As(err, &missing) || missing.IEType != ie.TypeBearerQoS {
		t.Fatalf("expected MissingIEError{BearerQoS}, got %v", err)
	}
}

// Rule C4: response header TEID must be the SGW's Sender F-TEID TEID from
// the request, never the request header TEID (0 on initial attach).
func TestMarshalCreateSessionResponse_HeaderTEIDIsSGWFTEID_NotRequestHeader(t *testing.T) {
	raw, err := buildMinimalCSReq(42)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	h, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	req, err := message.ParseCreateSessionRequest(h, ies)
	if err != nil {
		t.Fatalf("ParseCreateSessionRequest: %v", err)
	}
	if req.Header.TEID != 0 {
		t.Fatalf("test setup: expected request header TEID=0, got %d", req.Header.TEID)
	}

	resp, err := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, message.CreateSessionResponseParams{})
	if err != nil {
		t.Fatalf("MarshalCreateSessionResponse: %v", err)
	}
	respHdr, _, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if respHdr.TEID != 0xAAAA0001 {
		t.Fatalf("response header TEID = 0x%X, want 0xAAAA0001 (SGW's Sender F-TEID)", respHdr.TEID)
	}
	if respHdr.SequenceNumber != 42 {
		t.Fatalf("response seq = %d, want 42", respHdr.SequenceNumber)
	}
}

func TestMarshalCreateSessionResponse_AcceptIncludesAllRequiredIEs(t *testing.T) {
	raw, _ := buildMinimalCSReq(1)
	h, ies, _ := message.Parse(raw)
	req, _ := message.ParseCreateSessionRequest(h, ies)

	upfAddr := netip.MustParseAddr("10.0.0.2")
	ueAddr := netip.MustParseAddr("10.45.0.5")
	bearerCtx := ie.NewBearerContext(0,
		ie.NewEBI(5),
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewFTEID(2, ie.IFTypeS5S8UPGW, 1, upfAddr),
		ie.NewChargingID(1),
	)
	resp, err := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, message.CreateSessionResponseParams{
		PGWFTEID:      ie.NewFTEID(1, ie.IFTypeS5S8CPGW, 999, netip.MustParseAddr("10.0.0.3")),
		PAA:           ie.NewPAA(ie.PDNTypeIPv4, ueAddr),
		BearerContext: bearerCtx,
	})
	if err != nil {
		t.Fatalf("MarshalCreateSessionResponse: %v", err)
	}
	_, respIEs, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ie.FindFirst(respIEs, ie.TypeCause) == nil {
		t.Fatal("response missing Cause")
	}
	if ie.FindInstance(respIEs, ie.TypeFTEID, 1) == nil {
		t.Fatal("response missing PGW F-TEID (instance 1)")
	}
	if ie.FindFirst(respIEs, ie.TypePAA) == nil {
		t.Fatal("response missing PAA")
	}
	bc := ie.FindFirst(respIEs, ie.TypeBearerContext)
	if bc == nil {
		t.Fatal("response missing Bearer Context Created")
	}
	children, err := bc.ChildIEs()
	if err != nil {
		t.Fatalf("ChildIEs: %v", err)
	}
	if ie.FindInstance(children, ie.TypeFTEID, 2) == nil {
		t.Fatal("Bearer Context Created missing S5/S8-U PGW F-TEID (instance 2)")
	}
	if ie.FindFirst(children, ie.TypeCause) == nil {
		t.Fatal("Bearer Context Created missing per-bearer Cause")
	}
}

func FuzzParseCreateSessionRequest(f *testing.F) {
	seed, _ := buildMinimalCSReq(1)
	f.Add(seed)
	// Also seed a too-short bearer context and a request with no IEs.
	f.Add([]byte{0x48, 32, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		h, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		_, _ = message.ParseCreateSessionRequest(h, ies)
	})
}

// TestMarshalCreateSessionResponse_APNAMBR (audit M-3): Table 7.2.2-1
// "Aggregate Maximum Bit Rate (APN-AMBR) | C | ... if the received
// APN-AMBR has been modified by the PCRF" — instance 0, only when given.
func TestMarshalCreateSessionResponse_APNAMBR(t *testing.T) {
	req := &message.CreateSessionRequest{Header: message.Header{SequenceNumber: 1}}
	for _, withAMBR := range []bool{false, true} {
		var p message.CreateSessionResponseParams
		if withAMBR {
			p.APNAMBR = ie.NewAMBR(3000, 9000)
		}
		raw, err := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, p)
		if err != nil {
			t.Fatal(err)
		}
		_, ies, err := message.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		a := ie.FindFirst(ies, ie.TypeAMBR)
		if (a != nil) != withAMBR {
			t.Fatalf("withAMBR=%v: AMBR IE %v", withAMBR, a)
		}
		if a != nil {
			if ul, dl, _ := a.AMBRValue(); ul != 3000 || dl != 9000 || a.Instance != 0 {
				t.Fatalf("AMBR %d/%d instance %d", ul, dl, a.Instance)
			}
		}
	}
}
