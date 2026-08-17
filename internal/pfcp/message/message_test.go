package message_test

import (
	"bytes"
	"net/netip"
	"testing"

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
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()), ie.NewFARID(1))
	createFAR := ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW))

	raw, err := message.MarshalSessionEstablishmentRequest(1, nodeID, cpFSEID, []*ie.IE{createPDR}, []*ie.IE{createFAR})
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
	if len(req.CreatePDRs) != 1 || len(req.CreateFARs) != 1 {
		t.Fatalf("CreatePDRs=%d CreateFARs=%d, want 1,1", len(req.CreatePDRs), len(req.CreateFARs))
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
