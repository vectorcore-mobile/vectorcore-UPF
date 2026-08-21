package message_test

import (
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
	raw, err := message.MarshalUpdateBearerRequest(0xBBBB, 3, bc)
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
