package message_test

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
)

// TestHeaderWireFormat_AllFlagStates derives golden vectors from TS
// 29.244 Rel-15 §7.2.2.2 Figure 7.2.2.2-1 (node-level) and §7.2.2.3
// Figure 7.2.2.3-1 (session-level), exercising S=0, S=1, and S=1/MP=1 —
// C17: every header flag-bit state this phase's header format defines,
// not just the S=0 path Heartbeat/Association use.
func TestHeaderWireFormat_AllFlagStates(t *testing.T) {
	t.Run("S0_MP0_node_level", func(t *testing.T) {
		h := message.Header{MessageType: 1, SequenceNumber: 0x010203}
		got := message.MarshalHeader(h, 0)
		// Version=1 in bits 6-8 = 0x20, S=0, MP=0 -> octet1=0x20.
		want := []byte{0x20, 0x01, 0x00, 0x04, 0x01, 0x02, 0x03, 0x00}
		if !bytes.Equal(got, want) {
			t.Fatalf("MarshalHeader(S=0) = % x, want % x", got, want)
		}
		parsed, body, err := message.ParseHeader(got)
		if err != nil || len(body) != 0 {
			t.Fatalf("ParseHeader: %v (body len %d)", err, len(body))
		}
		if parsed.HasSEID || parsed.MessageType != 1 || parsed.SequenceNumber != 0x010203 {
			t.Fatalf("ParseHeader = %+v", parsed)
		}
	})
	t.Run("S1_MP0_session_level", func(t *testing.T) {
		h := message.Header{HasSEID: true, SEID: 0x0102030405060708, MessageType: 50, SequenceNumber: 0x0A0B0C}
		got := message.MarshalHeader(h, 0)
		want := []byte{
			0x21, 50, 0x00, 0x0C, // flags=0x20|0x01=0x21 (S=1), type=50, length=16-4=12
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // SEID
			0x0A, 0x0B, 0x0C, // seq
			0x00, // spare
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("MarshalHeader(S=1,MP=0) = % x, want % x", got, want)
		}
		parsed, _, err := message.ParseHeader(got)
		if err != nil {
			t.Fatalf("ParseHeader: %v", err)
		}
		if !parsed.HasSEID || parsed.SEID != 0x0102030405060708 || parsed.MP {
			t.Fatalf("ParseHeader = %+v", parsed)
		}
	})
	t.Run("S1_MP1_session_level_with_priority", func(t *testing.T) {
		// §7.2.2.4.1: "If the MP flag is set to '1', then bits 8 to 5 of
		// octet 16 shall indicate the message priority."
		h := message.Header{HasSEID: true, MP: true, MessagePriority: 5, SEID: 1, MessageType: 50, SequenceNumber: 1}
		got := message.MarshalHeader(h, 0)
		if got[0] != 0x23 { // S=1 (0x01) | MP=1 (0x02) with Version=1 (0x20) = 0x23
			t.Fatalf("octet1 = 0x%02x, want 0x23", got[0])
		}
		if got[15] != 0x50 { // priority 5 in bits 8-5 = 5<<4 = 0x50
			t.Fatalf("octet16 (priority) = 0x%02x, want 0x50", got[15])
		}
		parsed, _, err := message.ParseHeader(got)
		if err != nil || !parsed.MP || parsed.MessagePriority != 5 {
			t.Fatalf("ParseHeader = %+v err=%v", parsed, err)
		}
	})
}

func TestParseHeader_UnsupportedVersion(t *testing.T) {
	// Version=2 in bits 6-8 = 0x40.
	if _, _, err := message.ParseHeader([]byte{0x40, 1, 0, 4, 0, 0, 0, 0}); err == nil {
		t.Fatal("ParseHeader accepted version 2, want error (PFCP version is 1)")
	}
}

func TestParseHeader_Truncated(t *testing.T) {
	cases := [][]byte{
		{},
		{0x20, 1, 0, 4, 0, 0}, // node-level header too short
		{0x21, 50, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // session-level header too short
	}
	for i, b := range cases {
		if _, _, err := message.ParseHeader(b); err == nil {
			t.Fatalf("case %d: ParseHeader(% x) succeeded, want error", i, b)
		}
	}
}

func TestHeartbeatRoundTrip(t *testing.T) {
	raw, err := message.MarshalHeartbeatRequest(7, 3900000000)
	if err != nil {
		t.Fatalf("MarshalHeartbeatRequest: %v", err)
	}
	req, err := message.ParseHeartbeatRequest(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeatRequest: %v", err)
	}
	ts, err := req.RecoveryTimeStamp.RecoveryTimeStampValue()
	if err != nil || ts != 3900000000 {
		t.Fatalf("RecoveryTimeStampValue = %d err=%v", ts, err)
	}

	respRaw, err := message.MarshalHeartbeatResponse(req, 3900000001)
	if err != nil {
		t.Fatalf("MarshalHeartbeatResponse: %v", err)
	}
	resp, err := message.ParseHeartbeatResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseHeartbeatResponse: %v", err)
	}
	if resp.SequenceNumber != req.SequenceNumber {
		t.Fatalf("response seq %d != request seq %d", resp.SequenceNumber, req.SequenceNumber)
	}
}

func TestHeartbeatRequest_MissingMandatoryIE(t *testing.T) {
	h := message.Header{MessageType: message.MsgTypeHeartbeatRequest, SequenceNumber: 1}
	raw, _ := message.Marshal(h, nil) // no Recovery Time Stamp
	if _, err := message.ParseHeartbeatRequest(raw); err == nil {
		t.Fatal("ParseHeartbeatRequest accepted a request with no Recovery Time Stamp IE")
	}
}

func TestAssociationSetupRoundTrip(t *testing.T) {
	nodeID := ie.NewNodeIDIPv4(mustAddr("10.0.0.1"))
	raw, err := message.MarshalAssociationSetupRequest(1, nodeID, 100)
	if err != nil {
		t.Fatalf("MarshalAssociationSetupRequest: %v", err)
	}
	req, err := message.ParseAssociationSetupRequest(raw)
	if err != nil {
		t.Fatalf("ParseAssociationSetupRequest: %v", err)
	}

	respRaw, err := message.MarshalAssociationSetupResponse(req, ie.CauseRequestAccepted, nodeID, 200, ie.NewUPFunctionFeatures(ie.UPFunctionFeaturesFTUP))
	if err != nil {
		t.Fatalf("MarshalAssociationSetupResponse: %v", err)
	}
	resp, err := message.ParseAssociationSetupResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseAssociationSetupResponse: %v", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want %d", cause, ie.CauseRequestAccepted)
	}
	feat, err := resp.UPFunctionFeatures.UPFunctionFeaturesValue()
	if err != nil || feat != ie.UPFunctionFeaturesFTUP {
		t.Fatalf("UPFunctionFeaturesValue = %d err=%v", feat, err)
	}
}

func TestSessionEstablishmentRoundTrip(t *testing.T) {
	nodeID := ie.NewNodeIDIPv4(mustAddr("10.0.0.1"))
	cpFSEID := ie.NewFSEID(42, mustAddr("10.0.0.1"))
	createPDR := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()), ie.NewFARID(1), ie.NewQERID(1))
	createFAR := ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW))
	createQER := ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}), ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000}))

	raw, err := message.MarshalSessionEstablishmentRequest(1, nodeID, cpFSEID, []*ie.IE{createPDR}, []*ie.IE{createFAR}, []*ie.IE{createQER}, nil)
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentRequest: %v", err)
	}
	req, err := message.ParseSessionEstablishmentRequest(raw)
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentRequest: %v", err)
	}
	if req.SEID != 0 {
		t.Fatalf("initial request header SEID = %d, want 0 (§7.2.2.4.2)", req.SEID)
	}
	if len(req.CreatePDRs) != 1 || len(req.CreateFARs) != 1 || len(req.CreateQERs) != 1 {
		t.Fatalf("CreatePDRs=%d CreateFARs=%d CreateQERs=%d, want 1,1,1", len(req.CreatePDRs), len(req.CreateFARs), len(req.CreateQERs))
	}
	qerChildren, err := req.CreateQERs[0].Children()
	if err != nil {
		t.Fatalf("CreateQERs[0].Children: %v", err)
	}
	mbrIE := ie.Find(qerChildren, ie.TypeMBR)
	if mbrIE == nil {
		t.Fatalf("Create QER missing MBR child after round trip")
	}
	mbr, err := mbrIE.MBRValue()
	if err != nil || mbr.UL != 1000 || mbr.DL != 2000 {
		t.Fatalf("MBRValue = %+v err=%v, want {1000 2000}", mbr, err)
	}

	createdPDR := ie.NewCreatedPDR(ie.NewPDRID(1), ie.NewFTEIDv4(999, mustAddr("10.0.0.2")))
	respRaw, err := message.MarshalSessionEstablishmentResponse(req.SequenceNumber, 42, ie.CauseRequestAccepted, nodeID, ie.NewFSEID(777, mustAddr("10.0.0.2")), []*ie.IE{createdPDR})
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentResponse: %v", err)
	}
	resp, err := message.ParseSessionEstablishmentResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentResponse: %v", err)
	}
	if resp.SEID != 42 {
		t.Fatalf("response header SEID = %d, want 42 (CP's own SEID)", resp.SEID)
	}
	upFSEID, err := resp.UPFSEID.FSEIDValue()
	if err != nil || upFSEID.SEID != 777 {
		t.Fatalf("UPFSEID = %+v err=%v", upFSEID, err)
	}
	if len(resp.CreatedPDRs) != 1 {
		t.Fatalf("CreatedPDRs = %d, want 1", len(resp.CreatedPDRs))
	}
}

// TestSessionEstablishmentResponse_SuccessRequiresUPFSEID is the C11
// (applied to PFCP) success-path conditional-IE check per Table
// 7.5.3.1-1's condition text: "shall be present if the cause is set to
// 'Request accepted (success)'".
func TestSessionEstablishmentResponse_SuccessRequiresUPFSEID(t *testing.T) {
	h := message.Header{HasSEID: true, SEID: 42, MessageType: message.MsgTypeSessionEstablishmentResponse, SequenceNumber: 1}
	raw, _ := message.Marshal(h, []*ie.IE{ie.NewNodeIDIPv4(mustAddr("10.0.0.1")), ie.NewCause(ie.CauseRequestAccepted)})
	if _, err := message.ParseSessionEstablishmentResponse(raw); err == nil {
		t.Fatal("ParseSessionEstablishmentResponse accepted Cause=success with no UP F-SEID IE")
	}
}

func TestSessionEstablishmentRequest_InitialSEIDMustBeZero(t *testing.T) {
	h := message.Header{HasSEID: true, SEID: 5, MessageType: message.MsgTypeSessionEstablishmentRequest, SequenceNumber: 1}
	raw, _ := message.Marshal(h, []*ie.IE{
		ie.NewNodeIDIPv4(mustAddr("10.0.0.1")), ie.NewFSEID(1, mustAddr("10.0.0.1")),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEIDChoose())),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW)),
	})
	if _, err := message.ParseSessionEstablishmentRequest(raw); err == nil {
		t.Fatal("ParseSessionEstablishmentRequest accepted non-zero initial SEID, want error per §7.2.2.4.2")
	}
}

func TestSessionModificationAndDeletionRoundTrip(t *testing.T) {
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionFORW))
	raw, err := message.MarshalSessionModificationRequest(1, 777, []*ie.IE{updateFAR})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequest: %v", err)
	}
	req, err := message.ParseSessionModificationRequest(raw)
	if err != nil || req.SEID != 777 || len(req.UpdateFARs) != 1 {
		t.Fatalf("ParseSessionModificationRequest: %v req=%+v", err, req)
	}

	respRaw, err := message.MarshalSessionModificationResponse(1, 42, ie.CauseRequestAccepted)
	if err != nil {
		t.Fatalf("MarshalSessionModificationResponse: %v", err)
	}
	if _, err := message.ParseSessionModificationResponse(respRaw); err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}

	delRaw, err := message.MarshalSessionDeletionRequest(2, 777)
	if err != nil {
		t.Fatalf("MarshalSessionDeletionRequest: %v", err)
	}
	delReq, err := message.ParseSessionDeletionRequest(delRaw)
	if err != nil || delReq.SEID != 777 {
		t.Fatalf("ParseSessionDeletionRequest: %v req=%+v", err, delReq)
	}

	delRespRaw, err := message.MarshalSessionDeletionResponse(2, 42, ie.CauseRequestAccepted)
	if err != nil {
		t.Fatalf("MarshalSessionDeletionResponse: %v", err)
	}
	delResp, err := message.ParseSessionDeletionResponse(delRespRaw)
	if err != nil {
		t.Fatalf("ParseSessionDeletionResponse: %v", err)
	}
	cause, _ := delResp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want %d", cause, ie.CauseRequestAccepted)
	}
}

// TestSessionModificationRequestFull_UpdateQER (Stage C Phase 9b) proves
// MarshalSessionModificationRequestFull/ParseSessionModificationRequest
// carry Update QER end to end, alongside an unrelated Update FAR in the
// same request — both must survive independently.
func TestSessionModificationRequestFull_UpdateQER(t *testing.T) {
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW))
	updateQER := ie.NewUpdateQER(ie.NewQERID(1), ie.NewMBR(ie.BitRate{UL: 5000, DL: 10000}))
	raw, err := message.MarshalSessionModificationRequestFull(1, 777, message.SessionModificationRequestParams{
		UpdateFARs: []*ie.IE{updateFAR},
		UpdateQERs: []*ie.IE{updateQER},
	})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	req, err := message.ParseSessionModificationRequest(raw)
	if err != nil {
		t.Fatalf("ParseSessionModificationRequest: %v", err)
	}
	if len(req.UpdateFARs) != 1 {
		t.Fatalf("UpdateFARs = %d, want 1", len(req.UpdateFARs))
	}
	if len(req.UpdateQERs) != 1 {
		t.Fatalf("UpdateQERs = %d, want 1", len(req.UpdateQERs))
	}
	children, err := req.UpdateQERs[0].Children()
	if err != nil {
		t.Fatalf("UpdateQERs[0].Children: %v", err)
	}
	mbrIE := ie.Find(children, ie.TypeMBR)
	if mbrIE == nil {
		t.Fatal("Update QER missing MBR child")
	}
	mbr, err := mbrIE.MBRValue()
	if err != nil || mbr.UL != 5000 || mbr.DL != 10000 {
		t.Fatalf("MBRValue = %+v err=%v, want {UL:5000 DL:10000}", mbr, err)
	}
}

func TestResponseTypeFor_RequestTypeFor(t *testing.T) {
	pairs := map[uint8]uint8{
		message.MsgTypeHeartbeatRequest:            message.MsgTypeHeartbeatResponse,
		message.MsgTypeAssociationSetupRequest:     message.MsgTypeAssociationSetupResponse,
		message.MsgTypeSessionEstablishmentRequest: message.MsgTypeSessionEstablishmentResponse,
		message.MsgTypeSessionModificationRequest:  message.MsgTypeSessionModificationResponse,
		message.MsgTypeSessionDeletionRequest:      message.MsgTypeSessionDeletionResponse,
	}
	for req, want := range pairs {
		got, ok := message.ResponseTypeFor(req)
		if !ok || got != want {
			t.Fatalf("ResponseTypeFor(%d) = %d,%v want %d,true", req, got, ok, want)
		}
		back, ok := message.RequestTypeFor(want)
		if !ok || back != req {
			t.Fatalf("RequestTypeFor(%d) = %d,%v want %d,true", want, back, ok, req)
		}
	}
}

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

// FuzzParseHeader seeds from this file's golden wire vectors per rule C20.
func FuzzParseHeader(f *testing.F) {
	seeds := [][]byte{
		message.MarshalHeader(message.Header{MessageType: 1, SequenceNumber: 1}, 0),
		message.MarshalHeader(message.Header{HasSEID: true, SEID: 1, MessageType: 50, SequenceNumber: 1}, 0),
		message.MarshalHeader(message.Header{HasSEID: true, MP: true, MessagePriority: 3, SEID: 1, MessageType: 50, SequenceNumber: 1}, 0),
		{},
		{0x40, 1, 0, 4, 0, 0, 0, 0},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseHeader panicked on % x: %v", data, r)
			}
		}()
		_, _, _ = message.ParseHeader(data)
	})
}

// FuzzParseSessionEstablishmentRequest seeds from this file's golden wire
// vectors per rule C20 — this phase (Stage B Phase 7) modified
// ParseSessionEstablishmentRequest to also extract CreateQERs, a new
// grouped-IE decode path (QER ID, Gate Status, MBR) worth its own direct
// fuzz coverage beyond the generic FuzzParseIEs in internal/pfcp/ie.
func FuzzParseSessionEstablishmentRequest(f *testing.F) {
	nodeID := ie.NewNodeIDIPv4(mustAddr("10.0.0.1"))
	cpFSEID := ie.NewFSEID(42, mustAddr("10.0.0.1"))
	createPDR := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()), ie.NewFARID(1), ie.NewQERID(1))
	createFAR := ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW))
	createQER := ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}), ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000}))
	createQERNoMBR := ie.NewCreateQER(ie.NewQERID(2), ie.NewGateStatus(ie.GateStatus{UL: ie.GateClosed, DL: ie.GateClosed}))

	seeds := [][]byte{}
	if raw, err := message.MarshalSessionEstablishmentRequest(1, nodeID, cpFSEID, []*ie.IE{createPDR}, []*ie.IE{createFAR}, []*ie.IE{createQER}, nil); err == nil {
		seeds = append(seeds, raw)
	}
	if raw, err := message.MarshalSessionEstablishmentRequest(1, nodeID, cpFSEID, []*ie.IE{createPDR}, []*ie.IE{createFAR}, []*ie.IE{createQERNoMBR}, nil); err == nil {
		seeds = append(seeds, raw)
	}
	if raw, err := message.MarshalSessionEstablishmentRequest(1, nodeID, cpFSEID, []*ie.IE{createPDR}, []*ie.IE{createFAR}, nil, nil); err == nil {
		seeds = append(seeds, raw)
	}
	seeds = append(seeds, []byte{}, []byte{0x21, 50, 0, 4, 0, 0, 0, 0})
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseSessionEstablishmentRequest panicked on % x: %v", data, r)
			}
		}()
		_, _ = message.ParseSessionEstablishmentRequest(data)
	})
}

// FuzzParseSessionModificationRequest (Stage C Phase 9b, C20) —
// ParseSessionModificationRequest is modified this fix-up (UpdateQERs
// parsing added) and had no dedicated fuzz target before, despite being a
// public parser of untrusted PFCP wire input.
func FuzzParseSessionModificationRequest(f *testing.F) {
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW))
	updateQER := ie.NewUpdateQER(ie.NewQERID(1), ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}))
	updateQERWithMBR := ie.NewUpdateQER(ie.NewQERID(1), ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000}))
	// Stage C Phase 10b: Update URR (Gy CCA-U quota renewal).
	updateURR := ie.NewUpdateURR(ie.NewURRID(1), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 100_000_000}))

	seeds := [][]byte{}
	if raw, err := message.MarshalSessionModificationRequestFull(1, 777, message.SessionModificationRequestParams{
		UpdateFARs: []*ie.IE{updateFAR}, UpdateQERs: []*ie.IE{updateQER},
	}); err == nil {
		seeds = append(seeds, raw)
	}
	if raw, err := message.MarshalSessionModificationRequestFull(1, 777, message.SessionModificationRequestParams{
		UpdateQERs: []*ie.IE{updateQERWithMBR},
	}); err == nil {
		seeds = append(seeds, raw)
	}
	if raw, err := message.MarshalSessionModificationRequestFull(1, 777, message.SessionModificationRequestParams{
		UpdateURRs: []*ie.IE{updateURR},
	}); err == nil {
		seeds = append(seeds, raw)
	}
	if raw, err := message.MarshalSessionModificationRequest(1, 777, []*ie.IE{updateFAR}); err == nil {
		seeds = append(seeds, raw)
	}
	seeds = append(seeds, []byte{}, []byte{0x21, 52, 0, 4, 0, 0, 0, 0})
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseSessionModificationRequest panicked on % x: %v", data, r)
			}
		}()
		_, _ = message.ParseSessionModificationRequest(data)
	})
}

// TestSessionReportRequestRoundTrip proves the new (Stage C Phase 10)
// UP-function-initiated message round-trips: Report Type=USAR plus one
// Usage Report, header SEID = the CP's own F-SEID (§7.2.2.4.2).
func TestSessionReportRequestRoundTrip(t *testing.T) {
	reportType := ie.NewReportTypeUsageReport()
	usageReport := ie.NewUsageReport(
		ie.NewURRID(1),
		ie.NewURSEQN(0),
		ie.NewUsageReportTrigger(ie.UsageReportTrigger{VolumeQuota: true}),
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: 100_000_000}),
	)
	raw, err := message.MarshalSessionReportRequest(1, 0xC0FFEE, reportType, []*ie.IE{usageReport})
	if err != nil {
		t.Fatalf("MarshalSessionReportRequest: %v", err)
	}
	req, err := message.ParseSessionReportRequest(raw)
	if err != nil {
		t.Fatalf("ParseSessionReportRequest: %v", err)
	}
	if req.MessageType != message.MsgTypeSessionReportRequest {
		t.Fatalf("MessageType = %d, want %d", req.MessageType, message.MsgTypeSessionReportRequest)
	}
	if req.SEID != 0xC0FFEE {
		t.Fatalf("SEID = %d, want 0xC0FFEE (the CP's own F-SEID)", req.SEID)
	}
	if isUsar, _ := req.ReportType.ReportTypeIsUsageReport(); !isUsar {
		t.Fatalf("ReportType.ReportTypeIsUsageReport() = false, want true")
	}
	if len(req.UsageReports) != 1 {
		t.Fatalf("UsageReports = %d, want 1", len(req.UsageReports))
	}
}

func TestParseSessionReportRequest_RejectsUsarWithNoUsageReport(t *testing.T) {
	raw, err := message.MarshalSessionReportRequest(1, 1, ie.NewReportTypeUsageReport(), nil)
	if err != nil {
		t.Fatalf("MarshalSessionReportRequest: %v", err)
	}
	if _, err := message.ParseSessionReportRequest(raw); err == nil {
		t.Fatalf("ParseSessionReportRequest with USAR set and no Usage Report = nil error, want error (C11)")
	}
}

func TestParseSessionReportRequest_RejectsMissingReportType(t *testing.T) {
	h := message.Header{Version: 1, HasSEID: true, SEID: 1, MessageType: message.MsgTypeSessionReportRequest, SequenceNumber: 1}
	raw, err := message.Marshal(h, nil)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if _, err := message.ParseSessionReportRequest(raw); err == nil {
		t.Fatalf("ParseSessionReportRequest with no Report Type = nil error, want error")
	}
}

// TestSessionReportResponseRoundTrip proves the response direction.
func TestSessionReportResponseRoundTrip(t *testing.T) {
	raw, err := message.MarshalSessionReportResponse(1, 0xC0FFEE, ie.CauseRequestAccepted)
	if err != nil {
		t.Fatalf("MarshalSessionReportResponse: %v", err)
	}
	resp, err := message.ParseSessionReportResponse(raw)
	if err != nil {
		t.Fatalf("ParseSessionReportResponse: %v", err)
	}
	if resp.SEID != 0xC0FFEE {
		t.Fatalf("SEID = %d, want 0xC0FFEE", resp.SEID)
	}
	cause, err := resp.Cause.CauseValue()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("Cause = %d err=%v, want CauseRequestAccepted", cause, err)
	}
}

// FuzzParseSessionReportRequest (Stage C Phase 10, C20) —
// ParseSessionReportRequest is a new public parser of untrusted PFCP wire
// input (the UPF is untrusted from the SMF's perspective, same as every
// other inbound PFCP parser in this package).
func FuzzParseSessionReportRequest(f *testing.F) {
	usageReport := ie.NewUsageReport(
		ie.NewURRID(1),
		ie.NewURSEQN(0),
		ie.NewUsageReportTrigger(ie.UsageReportTrigger{VolumeThreshold: true, VolumeQuota: true}),
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: 42}),
	)
	seeds := [][]byte{}
	if raw, err := message.MarshalSessionReportRequest(1, 0xC0FFEE, ie.NewReportTypeUsageReport(), []*ie.IE{usageReport}); err == nil {
		seeds = append(seeds, raw)
	}
	if raw, err := message.MarshalSessionReportRequest(1, 1, ie.NewReportTypeUsageReport(), nil); err == nil {
		seeds = append(seeds, raw)
	}
	seeds = append(seeds, []byte{}, []byte{0x21, 56, 0, 4, 0, 0, 0, 0})
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseSessionReportRequest panicked on % x: %v", data, r)
			}
		}()
		_, _ = message.ParseSessionReportRequest(data)
	})
}

// TestSessionDeletionResponse_UsageReportsWire: golden bytes for a Session
// Deletion Response carrying one type-79 Usage Report (Table 7.5.7.1-1 /
// 7.5.7.2-1), derived by hand from the header layout (Figure 7.2.2.3-1:
// flags 0x21 = version 1, S=1) and IE TLV layout (type 2 octets, length 2
// octets): Cause (19, len 1, Request accepted = 1) + Usage Report (79,
// len 8) { URR ID (81, len 4, 1) }. Message length = 12 (SEID+seq+spare)
// + 5 + 12 = 29.
func TestSessionDeletionResponse_UsageReportsWire(t *testing.T) {
	ur := ie.NewUsageReportDeletion(ie.NewURRID(1))
	got, err := message.MarshalSessionDeletionResponse(0x010203, 0x1122334455667788, ie.CauseRequestAccepted, ur)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := []byte{
		0x21, 55, 0x00, 29,
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x01, 0x02, 0x03, 0x00,
		0x00, 19, 0x00, 0x01, 0x01,
		0x00, 79, 0x00, 0x08,
		0x00, 81, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got  % x\nwant % x", got, want)
	}
	resp, err := message.ParseSessionDeletionResponse(got)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(resp.UsageReports) != 1 || resp.UsageReports[0].Type != ie.TypeUsageReportDeletion {
		t.Fatalf("UsageReports = %+v, want one type-79 IE", resp.UsageReports)
	}
	// C1: Usage Report is C — absence must not be rejected.
	noUR, _ := message.MarshalSessionDeletionResponse(1, 1, ie.CauseRequestAccepted)
	if resp, err := message.ParseSessionDeletionResponse(noUR); err != nil || len(resp.UsageReports) != 0 {
		t.Fatalf("Parse without Usage Report = %+v, %v — want accepted, no reports", resp, err)
	}
}

func FuzzParseSessionDeletionResponse(f *testing.F) {
	ur := ie.NewUsageReportDeletion(
		ie.NewURRID(1),
		ie.NewURSEQN(3),
		ie.NewUsageReportTrigger(ie.UsageReportTrigger{Termination: true}),
		ie.NewStartTime(time.Unix(1700000000, 0)),
		ie.NewEndTime(time.Unix(1700000100, 0)),
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: 300, HasUL: true, UL: 100, HasDL: true, DL: 200}),
	)
	for _, urs := range [][]*ie.IE{nil, {ur}, {ur, ur}} {
		if raw, err := message.MarshalSessionDeletionResponse(1, 0xC0FFEE, ie.CauseRequestAccepted, urs...); err == nil {
			f.Add(raw)
		}
	}
	f.Add([]byte{0x21, 55, 0, 12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseSessionDeletionResponse panicked on % x: %v", data, r)
			}
		}()
		resp, err := message.ParseSessionDeletionResponse(data)
		if err != nil {
			return
		}
		for _, u := range resp.UsageReports {
			_, _ = u.Children()
		}
	})
}
