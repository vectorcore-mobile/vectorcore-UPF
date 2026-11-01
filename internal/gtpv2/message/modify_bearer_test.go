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
	// Audit M-1: an SGW relocation with a Secondary RAT report.
	m1, _ := message.Marshal(h, []*ie.IE{
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 2, netip.MustParseAddr("10.0.0.2")),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewFTEID(1, ie.IFTypeS5S8USGW, 3, netip.MustParseAddr("10.0.0.3"))),
		ie.NewBearerContext(1, ie.NewEBI(6)),
		ie.NewSecondaryRATUsageDataReport(ie.SecondaryRATUsageReport{IRPGW: true, EBI: 5, DL: 1, UL: 2}),
	})
	f.Add(m1)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		hdr, ies, err := message.Parse(data)
		if err != nil {
			return
		}
		req := message.ParseModifyBearerRequest(hdr, ies)
		for _, r := range req.SecondaryRATUsageDataReports {
			_, _ = r.SecondaryRATUsageDataReportValue()
		}
		for _, bc := range append(req.BearerContexts, req.BearerContextsToBeRemoved...) {
			_, _ = bc.ChildIEs()
		}
	})
}

// Audit M-1: Table 7.2.7-1 instances, and §7.7.10 — a repeated single IE
// keeps its first occurrence.
func TestParseModifyBearerRequest_M1Fields(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 1, SequenceNumber: 1}
	first := ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0x1111, netip.MustParseAddr("10.0.0.1"))
	second := ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0x2222, netip.MustParseAddr("10.0.0.2"))
	ind1 := &ie.IE{Type: ie.TypeIndication, Value: []byte{ie.IndicationHI, 0}}
	ind2 := &ie.IE{Type: ie.TypeIndication, Value: []byte{0, 0}}
	report := ie.NewSecondaryRATUsageDataReport(ie.SecondaryRATUsageReport{IRPGW: true, EBI: 5})
	report2 := ie.NewSecondaryRATUsageDataReport(ie.SecondaryRATUsageReport{IRPGW: true, EBI: 6})
	reportInst1 := ie.NewSecondaryRATUsageDataReport(ie.SecondaryRATUsageReport{IRPGW: true, EBI: 7})
	reportInst1.Instance = 1
	raw, err := message.Marshal(h, []*ie.IE{
		first, second, ind1, ind2,
		ie.NewBearerContext(0, ie.NewEBI(5)), ie.NewBearerContext(0, ie.NewEBI(6)),
		ie.NewBearerContext(1, ie.NewEBI(7)),
		ie.NewBearerContext(2, ie.NewEBI(8)), // no instance 2 in Table 7.2.7-1 (§7.7.9)
		report, report2, reportInst1,
	})
	if err != nil {
		t.Fatal(err)
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	req := message.ParseModifyBearerRequest(hdr, ies)
	if v, _ := req.FTEID.FTEIDValue(); v.TEID != 0x1111 {
		t.Fatalf("Sender F-TEID TEID %#x, want the first one (0x1111)", v.TEID)
	}
	if hi, _ := req.Indication.IndicationHIValue(); !hi {
		t.Fatal("Indication: want the first one (HI=1)")
	}
	if len(req.BearerContexts) != 2 || len(req.BearerContextsToBeRemoved) != 1 {
		t.Fatalf("Bearer Contexts to be modified %d, to be removed %d; want 2 and 1", len(req.BearerContexts), len(req.BearerContextsToBeRemoved))
	}
	if len(req.SecondaryRATUsageDataReports) != 2 {
		t.Fatalf("%d Secondary RAT reports, want the 2 at instance 0", len(req.SecondaryRATUsageDataReports))
	}
}

// Table 7.2.8-1: Cause first, the extra IEs, then Recovery.
func TestMarshalModifyBearerResponse_ExtraIEs(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: 1, SequenceNumber: 3}
	req := message.ParseModifyBearerRequest(h, nil)
	bc := ie.NewBearerContext(0, ie.NewEBI(5), ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil), ie.NewChargingID(0x42))
	raw, err := message.MarshalModifyBearerResponse(req, 0x99, ie.CauseRequestAccepted, ie.NewRecovery(7), ie.NewMSISDN("15551234567"), bc)
	if err != nil {
		t.Fatal(err)
	}
	_, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var types []uint8
	for _, i := range ies {
		types = append(types, i.Type)
	}
	want := []uint8{ie.TypeCause, ie.TypeMSISDN, ie.TypeBearerContext, ie.TypeRecovery}
	if len(types) != len(want) {
		t.Fatalf("IE types %v, want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("IE types %v, want %v", types, want)
		}
	}
}

// Audit M-1: the Delete Session Request's Sender F-TEID (instance 0) is
// kept for Table 7.2.9.1-1's "Invalid peer" check.
func TestParseDeleteSessionRequest_SenderFTEID(t *testing.T) {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: 1, SequenceNumber: 1}
	other := ie.NewFTEID(1, ie.IFTypeS5S8CSGW, 0x3333, netip.MustParseAddr("10.0.0.3"))
	f := ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0x4444, netip.MustParseAddr("10.0.0.4"))
	req := message.ParseDeleteSessionRequest(h, []*ie.IE{other, f})
	if req.FTEID != f {
		t.Fatalf("Sender F-TEID = %v, want the instance-0 one", req.FTEID)
	}
}
