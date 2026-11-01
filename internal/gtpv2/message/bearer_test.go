package message_test

import (
	"bytes"
	"net/netip"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
)

// ── Create Bearer ──────────────────────────────────────────────────────

func TestMarshalCreateBearerRequest_Shape(t *testing.T) {
	bc := ie.NewBearerContext(0,
		ie.NewEBI(0),
		ie.NewBearerTFT([]byte{0x21, 0x21, 0x01, 0x02, 0x30, 17}),
		ie.NewBearerQoS(0, 0, 0, 1, 0, 0, 0, 0),
		ie.NewFTEID(1, ie.IFTypeS5S8UPGW, 0x1234, netip.MustParseAddr("10.0.0.9")),
	)
	raw, err := message.MarshalCreateBearerRequest(0xAAAA, 5, 7, bc)
	if err != nil {
		t.Fatalf("MarshalCreateBearerRequest: %v", err)
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if hdr.MessageType != message.MsgTypeCreateBearerRequest {
		t.Fatalf("message type = %d, want %d", hdr.MessageType, message.MsgTypeCreateBearerRequest)
	}
	if hdr.TEID != 0xAAAA || hdr.SequenceNumber != 5 {
		t.Fatalf("header = %+v", hdr)
	}
	// LBI: Table 7.2.3-1's "IE Type" column names it EBI, instance 0.
	lbiIE := ie.FindFirst(ies, ie.TypeEBI)
	if lbiIE == nil {
		t.Fatal("LBI (EBI, instance 0) missing at message level")
	}
	if lbi, err := lbiIE.EBIValue(); err != nil || lbi != 7 {
		t.Fatalf("LBI = %d, err=%v, want 7", lbi, err)
	}
	bcs := ie.FindAll(ies, ie.TypeBearerContext)
	if len(bcs) != 1 {
		t.Fatalf("bearer contexts = %d, want 1", len(bcs))
	}
	children, err := bcs[0].ChildIEs()
	if err != nil {
		t.Fatalf("ChildIEs: %v", err)
	}
	if ie.FindFirst(children, ie.TypeBearerQoS) == nil {
		t.Fatal("Bearer Context missing Bearer QoS (M per Table 7.2.3-2, verified against vectorcore-sgw)")
	}
	if ie.FindFirst(children, ie.TypeBearerTFT) == nil {
		t.Fatal("Bearer Context missing Bearer TFT (M per Table 7.2.3-2, verified against vectorcore-sgw)")
	}
	pgwFTEID := ie.FindInstance(children, ie.TypeFTEID, 1)
	if pgwFTEID == nil {
		t.Fatal("Bearer Context missing S5/8-U PGW F-TEID at instance 1 (verified against vectorcore-sgw's buildCreateBearerS5CResponseContext/prepareCreateBearerRelay)")
	}
}

func TestParseCreateBearerResponse_RequiresCause(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateBearerResponse, TEID: 1, SequenceNumber: 1}
	if _, err := message.ParseCreateBearerResponse(h, nil); err == nil {
		t.Fatal("expected error when Cause is absent (Table 7.2.4-1: M)")
	}
}

func TestParseCreateBearerResponse_RequiresPerContextEBIAndCause(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateBearerResponse, TEID: 1, SequenceNumber: 1}
	ies := []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewBearerContext(0, ie.NewEBI(5)), // missing per-context Cause
	}
	if _, err := message.ParseCreateBearerResponse(h, ies); err == nil {
		t.Fatal("expected error when a Bearer Context is missing its Cause (Table 7.2.4-2: M)")
	}
}

func TestParseCreateBearerResponse_Accepted(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateBearerResponse, TEID: 1, SequenceNumber: 1}
	ies := []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewBearerContext(0,
			ie.NewEBI(6),
			ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
			ie.NewFTEID(2, ie.IFTypeS5S8USGW, 0x11, netip.MustParseAddr("10.1.1.1")),
			ie.NewFTEID(3, ie.IFTypeS5S8UPGW, 0x22, netip.MustParseAddr("10.0.0.9")),
		),
	}
	resp, err := message.ParseCreateBearerResponse(h, ies)
	if err != nil {
		t.Fatalf("ParseCreateBearerResponse: %v", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d", cause)
	}
	if len(resp.BearerContexts) != 1 {
		t.Fatalf("bearer contexts = %d, want 1", len(resp.BearerContexts))
	}
	children, _ := resp.BearerContexts[0].ChildIEs()
	sgwF := ie.FindInstance(children, ie.TypeFTEID, 2)
	pgwF := ie.FindInstance(children, ie.TypeFTEID, 3)
	if sgwF == nil || pgwF == nil {
		t.Fatal("expected SGW-U F-TEID at instance 2 and echoed PGW-U F-TEID at instance 3 (verified against vectorcore-sgw's buildCreateBearerS5CResponseContext)")
	}
}

func FuzzParseCreateBearerResponse(f *testing.F) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateBearerResponse, TEID: 1, SequenceNumber: 1}
	seed, _ := message.Marshal(h, []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)),
	})
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		hdr, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		_, _ = message.ParseCreateBearerResponse(hdr, ies)
	})
}

// ── Update Bearer ──────────────────────────────────────────────────────

func TestMarshalUpdateBearerRequest_Shape(t *testing.T) {
	bc := ie.NewBearerContext(0, ie.NewEBI(6), ie.NewBearerQoS(0, 0, 0, 1, 0, 0, 0, 0))
	raw, err := message.MarshalUpdateBearerRequest(0xBBBB, 3, ie.NewAMBR(1000, 2000), bc)
	if err != nil {
		t.Fatalf("MarshalUpdateBearerRequest: %v", err)
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if hdr.MessageType != message.MsgTypeUpdateBearerRequest {
		t.Fatalf("message type = %d", hdr.MessageType)
	}
	if len(ie.FindAll(ies, ie.TypeBearerContext)) != 1 {
		t.Fatal("expected one Bearer Context (M per Table 7.2.15-1)")
	}
}

func TestParseUpdateBearerResponse_RequiresCause(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeUpdateBearerResponse, TEID: 1, SequenceNumber: 1}
	if _, err := message.ParseUpdateBearerResponse(h, nil); err == nil {
		t.Fatal("expected error when Cause is absent (Table 7.2.16-1: M)")
	}
}

func FuzzParseUpdateBearerResponse(f *testing.F) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeUpdateBearerResponse, TEID: 1, SequenceNumber: 1}
	seed, _ := message.Marshal(h, []*ie.IE{ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)})
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		hdr, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		_, _ = message.ParseUpdateBearerResponse(hdr, ies)
	})
}

// ── Delete Bearer ──────────────────────────────────────────────────────

func TestMarshalDeleteBearerRequest_FlatEBIsNotBearerContext(t *testing.T) {
	// Per Table 7.2.9.2-1 and verified against vectorcore-sgw's
	// handleDeleteBearer (dbReq.EBIs is []*ie.IE of bare EBI IEs): Delete
	// Bearer Request carries flat EBI IEs, not Bearer-Context-wrapped ones.
	raw, err := message.MarshalDeleteBearerRequest(0xCCCC, 9, 6, 7)
	if err != nil {
		t.Fatalf("MarshalDeleteBearerRequest: %v", err)
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if hdr.MessageType != message.MsgTypeDeleteBearerRequest {
		t.Fatalf("message type = %d", hdr.MessageType)
	}
	if len(ie.FindAll(ies, ie.TypeBearerContext)) != 0 {
		t.Fatal("Delete Bearer Request must not wrap EBIs in a Bearer Context")
	}
	ebis := ie.FindAll(ies, ie.TypeEBI)
	if len(ebis) != 2 {
		t.Fatalf("EBI count = %d, want 2", len(ebis))
	}
}

// Golden Delete Bearer Requests derived by hand (rule C14) from TS 29.274
// Rel-15 §5.1 (header: octet 1 = version 2 | T=1 = 0x48, type 99 = 0x63,
// Length = octets after the first 4: TEID 4 + Sequence 3 + spare 1 + IEs)
// and Table 7.2.9.2-1 (EBI IE type 73 = 0x49: LBI at instance 0, EPS
// Bearer IDs at instance 1; Cause IE type 2, 2 value octets).
func TestMarshalDeleteBearerRequest_Golden(t *testing.T) {
	// Dedicated bearers 6 and 7: EPS Bearer IDs, instance 1.
	want := []byte{0x48, 0x63, 0x00, 0x12, 0x00, 0x00, 0xCC, 0xCC, 0x00, 0x00, 0x09, 0x00,
		0x49, 0x00, 0x01, 0x01, 0x06,
		0x49, 0x00, 0x01, 0x01, 0x07}
	got, err := message.MarshalDeleteBearerRequest(0xCCCC, 9, 6, 7)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("dedicated Delete Bearer Request\n got % x (%v)\nwant % x", got, err, want)
	}
	// Whole PDN connection, LBI 5 (instance 0), Cause 10 "Access changed
	// from Non-3GPP to 3GPP" (instance 0, flags octet 0).
	want = []byte{0x48, 0x63, 0x00, 0x13, 0x00, 0x00, 0xCC, 0xCC, 0x00, 0x00, 0x09, 0x00,
		0x49, 0x00, 0x01, 0x00, 0x05,
		0x02, 0x00, 0x02, 0x00, 0x0A, 0x00}
	got, err = message.MarshalDeleteBearerRequestPDN(0xCCCC, 9, 5, ie.CauseAccessChangedFromNon3GPPTo3GPP)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("PDN Delete Bearer Request\n got % x (%v)\nwant % x", got, err, want)
	}
	// Cause 4 "RAT changed from 3GPP to Non-3GPP" toward an SGW.
	got, _ = message.MarshalDeleteBearerRequestPDN(0xCCCC, 9, 5, ie.CauseRATChangedFrom3GPPToNon3GPP)
	if got[len(got)-2] != 0x04 {
		t.Fatalf("cause octet = %#x, want 0x04", got[len(got)-2])
	}
	// No cause: LBI only.
	got, _ = message.MarshalDeleteBearerRequestPDN(0xCCCC, 9, 5, 0)
	if len(got) != 12+5 {
		t.Fatalf("LBI-only request is %d octets, want 17", len(got))
	}
}

func TestParseDeleteBearerResponse_RequiresCause(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteBearerResponse, TEID: 1, SequenceNumber: 1}
	if _, err := message.ParseDeleteBearerResponse(h, nil); err == nil {
		t.Fatal("expected error when Cause is absent (Table 7.2.10.2-1: M)")
	}
}

func FuzzParseDeleteBearerResponse(f *testing.F) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteBearerResponse, TEID: 1, SequenceNumber: 1}
	seed, _ := message.Marshal(h, []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewBearerContext(0, ie.NewEBI(6), ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)),
	})
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		hdr, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		_, _ = message.ParseDeleteBearerResponse(hdr, ies)
	})
}

// TestMarshalUpdateBearerRequest (audit M-3/M-15): TS 29.274 Table
// 7.2.15-1 — "Bearer Contexts | M" and "Aggregate Maximum Bit Rate
// (APN-AMBR) | M | APN-AMBR | AMBR | 0" (vectorcore-sgw's
// ParseUpdateBearerRequest rejects a request without either); type 97.
func TestMarshalUpdateBearerRequest(t *testing.T) {
	bc := ie.NewBearerContext(0, ie.NewEBI(5))
	raw, err := message.MarshalUpdateBearerRequest(0x77, 9, ie.NewAMBR(3000, 9000), bc)
	if err != nil {
		t.Fatal(err)
	}
	h, ies, err := message.Parse(raw)
	if err != nil || h.MessageType != message.MsgTypeUpdateBearerRequest || h.TEID != 0x77 || h.SequenceNumber != 9 {
		t.Fatalf("header %+v (%v)", h, err)
	}
	a := ie.FindFirst(ies, ie.TypeAMBR)
	if a == nil || a.Instance != 0 {
		t.Fatal("no APN-AMBR at instance 0")
	}
	if ul, dl, _ := a.AMBRValue(); ul != 3000 || dl != 9000 {
		t.Fatalf("APN-AMBR %d/%d", ul, dl)
	}
	if bcs := ie.FindAll(ies, ie.TypeBearerContext); len(bcs) != 1 || bcs[0].Instance != 0 {
		t.Fatalf("Bearer Contexts %+v", bcs)
	}
	if _, err := message.MarshalUpdateBearerRequest(0x77, 9, nil, bc); err == nil {
		t.Fatal("accepted without the APN-AMBR")
	}
	if _, err := message.MarshalUpdateBearerRequest(0x77, 9, ie.NewAMBR(1, 1)); err == nil {
		t.Fatal("accepted without a Bearer Context")
	}
}
