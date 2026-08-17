package message_test

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
)

func TestParseModifyBearerRequest_NoMandatoryIEs(t *testing.T) {
	// Table 7.2.7-1: every field this phase exposes is C — an MBReq with
	// zero IEs must parse without error.
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 12345, SequenceNumber: 7}
	req := message.ParseModifyBearerRequest(h, nil)
	if req.FTEID != nil || len(req.BearerContexts) != 0 {
		t.Fatalf("expected empty request, got %+v", req)
	}
}

// Rule C4: response header TEID is the SGW's control TEID (caller-supplied
// peerTEID), never req.Header.TEID (which on this message is this SMF's
// own TEID, since the SGW addresses MBReq to the TEID we allocated).
func TestMarshalModifyBearerResponse_UsesCallerSuppliedPeerTEID(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 0xAAAA, SequenceNumber: 9}
	req := message.ParseModifyBearerRequest(h, nil)

	resp, err := message.MarshalModifyBearerResponse(req, 0xBBBB, ie.CauseRequestAccepted, nil)
	if err != nil {
		t.Fatalf("MarshalModifyBearerResponse: %v", err)
	}
	respHdr, _, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if respHdr.TEID != 0xBBBB {
		t.Fatalf("response header TEID = 0x%X, want 0xBBBB (peerTEID, not req.Header.TEID=0x%X)", respHdr.TEID, h.TEID)
	}
	if respHdr.SequenceNumber != 9 {
		t.Fatalf("response seq = %d, want 9", respHdr.SequenceNumber)
	}
}

func TestMarshalModifyBearerResponse_ContextNotFound(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 1, SequenceNumber: 1}
	req := message.ParseModifyBearerRequest(h, nil)
	resp, err := message.MarshalModifyBearerResponse(req, 0, ie.CauseContextNotFound, nil)
	if err != nil {
		t.Fatalf("MarshalModifyBearerResponse: %v", err)
	}
	_, ies, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseContextNotFound {
		t.Fatalf("cause = %d, err=%v, want %d", cause, err, ie.CauseContextNotFound)
	}
}

func FuzzParseModifyBearerRequest(f *testing.F) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 1, SequenceNumber: 1}
	seed, _ := message.Marshal(h, []*ie.IE{ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 1, netip.MustParseAddr("10.0.0.1"))})
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		hdr, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		_ = message.ParseModifyBearerRequest(hdr, ies)
	})
}
