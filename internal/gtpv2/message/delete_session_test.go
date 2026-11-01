package message_test

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
)

func TestParseDeleteSessionRequest_NoMandatoryIEs(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: 1, SequenceNumber: 1}
	req := message.ParseDeleteSessionRequest(h, nil)
	if req.Cause != nil || req.EBI != nil {
		t.Fatalf("expected empty request, got %+v", req)
	}
}

// Rule C4: response header TEID is the SGW's control TEID (caller-supplied
// peerTEID), not req.Header.TEID (this SMF's own TEID — the SGW addresses
// DSReq to the TEID we allocated in the Create Session Response).
func TestMarshalDeleteSessionResponse_UsesCallerSuppliedPeerTEID(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: 0xCCCC, SequenceNumber: 3}
	req := message.ParseDeleteSessionRequest(h, nil)

	resp, err := message.MarshalDeleteSessionResponse(req, 0xDDDD, ie.CauseRequestAccepted, nil)
	if err != nil {
		t.Fatalf("MarshalDeleteSessionResponse: %v", err)
	}
	respHdr, ies, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if respHdr.TEID != 0xDDDD {
		t.Fatalf("response header TEID = 0x%X, want 0xDDDD", respHdr.TEID)
	}
	cause, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, err=%v", cause, err)
	}
}

func FuzzParseDeleteSessionRequest(f *testing.F) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: 1, SequenceNumber: 1}
	seed, _ := message.Marshal(h, []*ie.IE{ie.NewEBI(5), ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)})
	f.Add(seed)
	// Audit M-1: with a Sender F-TEID (Table 7.2.9.1-1, instance 0).
	m1, _ := message.Marshal(h, []*ie.IE{ie.NewEBI(5), ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 9, netip.MustParseAddr("10.0.0.9"))})
	f.Add(m1)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		hdr, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		if req := message.ParseDeleteSessionRequest(hdr, ies); req.FTEID != nil {
			_, _ = req.FTEID.FTEIDValue()
		}
	})
}
