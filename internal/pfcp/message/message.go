// Package message implements PFCP message header and message-type
// encode/decode per TS 29.244 Rel-15 §7, scoped to Stage A Phase 3: PFCP
// Heartbeat, Association Setup, and PDR+FAR-only Session
// Establishment/Modification/Deletion.
package message

import (
	"encoding/binary"
	"fmt"

	"vectorcore-upf/internal/pfcp/ie"
)

// Message type codes per TS 29.244 Rel-15 Table 7.3-1 ("Message Types"),
// extracted from docs/specs/29244-fa0.docx.
const (
	MsgTypeHeartbeatRequest         uint8 = 1 // Table 7.3-1: "1 | PFCP Heartbeat Request"
	MsgTypeHeartbeatResponse        uint8 = 2 // Table 7.3-1: "2 | PFCP Heartbeat Response"
	MsgTypeAssociationSetupRequest  uint8 = 5 // Table 7.3-1: "5 | PFCP Association Setup Request"
	MsgTypeAssociationSetupResponse uint8 = 6 // Table 7.3-1: "6 | PFCP Association Setup Response"

	MsgTypeSessionEstablishmentRequest  uint8 = 50 // Table 7.3-1: "50 | PFCP Session Establishment Request"
	MsgTypeSessionEstablishmentResponse uint8 = 51 // Table 7.3-1: "51 | PFCP Session Establishment Response"
	MsgTypeSessionModificationRequest   uint8 = 52 // Table 7.3-1: "52 | PFCP Session Modification Request"
	MsgTypeSessionModificationResponse  uint8 = 53 // Table 7.3-1: "53 | PFCP Session Modification Response"
	MsgTypeSessionDeletionRequest       uint8 = 54 // Table 7.3-1: "54 | PFCP Session Deletion Request"
	MsgTypeSessionDeletionResponse      uint8 = 55 // Table 7.3-1: "55 | PFCP Session Deletion Response"
	// MsgTypeSessionReportRequest/Response (Stage C Phase 10) per Table
	// 7.3-1: "56 | PFCP Session Report Request", "57 | PFCP Session Report
	// Response" — extracted from docs/specs/29244-fa0.docx. UP-function-
	// initiated (the UPF originates the request, the SMF responds) —
	// direction-reversed from every other session-level message pair in
	// this file.
	MsgTypeSessionReportRequest  uint8 = 56
	MsgTypeSessionReportResponse uint8 = 57
)

// ResponseTypeFor returns the response message type for a given request
// type. Never compute response type arithmetically (rule C5 applied to
// PFCP by analogy).
func ResponseTypeFor(reqType uint8) (uint8, bool) {
	switch reqType {
	case MsgTypeHeartbeatRequest:
		return MsgTypeHeartbeatResponse, true
	case MsgTypeAssociationSetupRequest:
		return MsgTypeAssociationSetupResponse, true
	case MsgTypeSessionEstablishmentRequest:
		return MsgTypeSessionEstablishmentResponse, true
	case MsgTypeSessionModificationRequest:
		return MsgTypeSessionModificationResponse, true
	case MsgTypeSessionDeletionRequest:
		return MsgTypeSessionDeletionResponse, true
	case MsgTypeSessionReportRequest:
		return MsgTypeSessionReportResponse, true
	}
	return 0, false
}

// RequestTypeFor is the inverse of ResponseTypeFor, used by the transport
// layer to recognize response messages generically.
func RequestTypeFor(respType uint8) (uint8, bool) {
	switch respType {
	case MsgTypeHeartbeatResponse:
		return MsgTypeHeartbeatRequest, true
	case MsgTypeAssociationSetupResponse:
		return MsgTypeAssociationSetupRequest, true
	case MsgTypeSessionEstablishmentResponse:
		return MsgTypeSessionEstablishmentRequest, true
	case MsgTypeSessionModificationResponse:
		return MsgTypeSessionModificationRequest, true
	case MsgTypeSessionDeletionResponse:
		return MsgTypeSessionDeletionRequest, true
	case MsgTypeSessionReportResponse:
		return MsgTypeSessionReportRequest, true
	}
	return 0, false
}

const (
	pfcpVersion           uint8 = 1  // §7.2.2.4.1: "Bits 6 to 8, which represent the PFCP version, shall be set to decimal 1"
	headerLenNodeLevel          = 8  // S=0: flags(1)|type(1)|len(2)|seq(3)|spare(1), §7.2.2.2 Figure 7.2.2.2-1
	headerLenSessionLevel       = 16 // S=1: flags(1)|type(1)|len(2)|SEID(8)|seq(3)|spare(1), §7.2.2.3 Figure 7.2.2.3-1
)

// Header is a parsed PFCP message header per TS 29.244 Rel-15 §7.2.2.
//
// Octet 1 bit layout, per §7.2.2.1 Figure 7.2.2.1-1 and §7.2.2.4.1:
// "Bit 1 represents the SEID flag (T)" [named "S" in §7.2.2.4.1's usage
// text — the figure's "T" and the usage clause's "S" refer to the same
// bit], "Bit 2 represents the MP flag", "Bit 3 to 5 are spare", "Bits 6-8
// represent the Version field" (= decimal 1, i.e. 0x20 when placed in
// bits 6-8 of the octet).
//
// Node-level wire format (S=0, §7.2.2.2 Figure 7.2.2.2-1):
//
//	Octet 1:   Version(3)=1 | Spare(3) | MP(1) | S(1)=0
//	Octet 2:   Message Type
//	Octets 3-4: Message Length (total - 4)
//	Octets 5-7: Sequence Number (24-bit big-endian)
//	Octet 8:   Spare
//
// Session-level wire format (S=1, §7.2.2.3 Figure 7.2.2.3-1):
//
//	Octet 1:     Version(3)=1 | Spare(3) | MP(1) | S(1)=1
//	Octet 2:     Message Type
//	Octets 3-4:  Message Length (total - 4)
//	Octets 5-12: SEID (8 bytes, big-endian)
//	Octets 13-15: Sequence Number (24-bit big-endian)
//	Octet 16:    MP=1 -> bits 8-5: Message Priority, bits 4-1: Spare; MP=0 -> Spare
type Header struct {
	Version         uint8
	HasSEID         bool // S flag
	MP              bool
	MessagePriority uint8
	MessageType     uint8
	Length          uint16
	SEID            uint64
	SequenceNumber  uint32 // 24-bit
}

// ParseHeader decodes a PFCP message header from b. Returns the header,
// body bytes bounded by the declared Length field, and any error.
func ParseHeader(b []byte) (Header, []byte, error) {
	if len(b) < headerLenNodeLevel {
		return Header{}, nil, fmt.Errorf("PFCP header too short: %d bytes", len(b))
	}
	version := (b[0] >> 5) & 0x07
	if version != pfcpVersion {
		return Header{}, nil, fmt.Errorf("PFCP unsupported version: %d", version)
	}
	h := Header{
		Version:     version,
		HasSEID:     b[0]&0x01 != 0, // §7.2.2.4.1: "Bit 1 represents the S flag"
		MessageType: b[1],
		Length:      binary.BigEndian.Uint16(b[2:4]),
	}
	if h.HasSEID {
		h.MP = b[0]&0x02 != 0 // §7.2.2.4.1: "Bit 2 represents the MP flag"
	}

	minHeaderSize := headerLenNodeLevel
	if h.HasSEID {
		minHeaderSize = headerLenSessionLevel
	}
	if len(b) < minHeaderSize {
		return Header{}, nil, fmt.Errorf("PFCP header (with SEID) too short: %d bytes", len(b))
	}

	if h.HasSEID {
		h.SEID = binary.BigEndian.Uint64(b[4:12])
		h.SequenceNumber = uint32(b[12])<<16 | uint32(b[13])<<8 | uint32(b[14])
		if h.MP {
			h.MessagePriority = b[15] >> 4
		}
	} else {
		h.SequenceNumber = uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	}

	declaredTotal := 4 + int(h.Length)
	if declaredTotal < minHeaderSize {
		return Header{}, nil, fmt.Errorf("PFCP declared length %d too small for header", h.Length)
	}
	if declaredTotal > len(b) {
		return Header{}, nil, fmt.Errorf("PFCP message truncated: declared %d bytes, received %d", declaredTotal, len(b))
	}
	return h, b[minHeaderSize:declaredTotal], nil
}

// MarshalHeader encodes a PFCP header (node-level if !h.HasSEID,
// session-level if h.HasSEID). bodyLen is the byte length of the IEs that
// follow.
func MarshalHeader(h Header, bodyLen int) []byte {
	if h.HasSEID {
		buf := make([]byte, headerLenSessionLevel)
		buf[0] = (pfcpVersion << 5) | 0x01 // Version=1 in bits 6-8, S=1 (bit 1)
		if h.MP {
			buf[0] |= 0x02 // MP (bit 2)
		}
		buf[1] = h.MessageType
		binary.BigEndian.PutUint16(buf[2:4], uint16(headerLenSessionLevel-4+bodyLen))
		binary.BigEndian.PutUint64(buf[4:12], h.SEID)
		buf[12] = byte(h.SequenceNumber >> 16)
		buf[13] = byte(h.SequenceNumber >> 8)
		buf[14] = byte(h.SequenceNumber)
		if h.MP {
			buf[15] = (h.MessagePriority & 0x0F) << 4
		}
		return buf
	}
	buf := make([]byte, headerLenNodeLevel)
	buf[0] = pfcpVersion << 5 // Version=1 in bits 6-8; S=0, MP=0
	buf[1] = h.MessageType
	binary.BigEndian.PutUint16(buf[2:4], uint16(headerLenNodeLevel-4+bodyLen))
	buf[4] = byte(h.SequenceNumber >> 16)
	buf[5] = byte(h.SequenceNumber >> 8)
	buf[6] = byte(h.SequenceNumber)
	return buf
}

// Marshal encodes a complete PFCP message (header + IEs).
func Marshal(h Header, ies []*ie.IE) ([]byte, error) {
	var body []byte
	for _, i := range ies {
		body = append(body, i.Marshal()...)
	}
	return append(MarshalHeader(h, len(body)), body...), nil
}

// Parse decodes a complete PFCP message.
func Parse(b []byte) (Header, []*ie.IE, error) {
	h, body, err := ParseHeader(b)
	if err != nil {
		return Header{}, nil, err
	}
	ies, err := ie.ParseIEs(body)
	if err != nil {
		return Header{}, nil, fmt.Errorf("PFCP IE parse: %w", err)
	}
	return h, ies, nil
}

// ── Node-level messages ──────────────────────────────────────────────────

// HeartbeatRequest is a parsed PFCP Heartbeat Request per TS 29.244
// Rel-15 Table 7.4.2.1-1.
type HeartbeatRequest struct {
	Header
	RecoveryTimeStamp *ie.IE // M per Table 7.4.2.1-1: "This IE shall contain the time stamp when the PFCP entity was started"
}

// ParseHeartbeatRequest decodes raw PFCP bytes.
func ParseHeartbeatRequest(b []byte) (*HeartbeatRequest, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if h.HasSEID {
		return nil, fmt.Errorf("HeartbeatRequest: S flag must be 0 for node-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeHeartbeatRequest {
		return nil, fmt.Errorf("HeartbeatRequest: wrong message type %d (want %d)", h.MessageType, MsgTypeHeartbeatRequest)
	}
	req := &HeartbeatRequest{Header: h, RecoveryTimeStamp: ie.Find(ies, ie.TypeRecoveryTimeStamp)}
	if req.RecoveryTimeStamp == nil {
		return nil, fmt.Errorf("HeartbeatRequest: missing mandatory Recovery Time Stamp IE (Table 7.4.2.1-1)")
	}
	return req, nil
}

// MarshalHeartbeatRequest builds a Heartbeat Request.
func MarshalHeartbeatRequest(seq uint32, recoveryTimeStamp uint32) ([]byte, error) {
	h := Header{Version: pfcpVersion, MessageType: MsgTypeHeartbeatRequest, SequenceNumber: seq}
	return Marshal(h, []*ie.IE{ie.NewRecoveryTimeStamp(recoveryTimeStamp)})
}

// HeartbeatResponse is a parsed PFCP Heartbeat Response per TS 29.244
// Rel-15 Table 7.4.2.2-1.
type HeartbeatResponse struct {
	Header
	RecoveryTimeStamp *ie.IE // M per Table 7.4.2.2-1
}

// ParseHeartbeatResponse decodes raw PFCP bytes.
func ParseHeartbeatResponse(b []byte) (*HeartbeatResponse, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if h.HasSEID {
		return nil, fmt.Errorf("HeartbeatResponse: S flag must be 0 for node-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeHeartbeatResponse {
		return nil, fmt.Errorf("HeartbeatResponse: wrong message type %d (want %d)", h.MessageType, MsgTypeHeartbeatResponse)
	}
	resp := &HeartbeatResponse{Header: h, RecoveryTimeStamp: ie.Find(ies, ie.TypeRecoveryTimeStamp)}
	if resp.RecoveryTimeStamp == nil {
		return nil, fmt.Errorf("HeartbeatResponse: missing mandatory Recovery Time Stamp IE (Table 7.4.2.2-1)")
	}
	return resp, nil
}

// MarshalHeartbeatResponse builds a Heartbeat Response echoing the
// request's sequence number.
func MarshalHeartbeatResponse(req *HeartbeatRequest, recoveryTimeStamp uint32) ([]byte, error) {
	h := Header{Version: pfcpVersion, MessageType: MsgTypeHeartbeatResponse, SequenceNumber: req.SequenceNumber}
	return Marshal(h, []*ie.IE{ie.NewRecoveryTimeStamp(recoveryTimeStamp)})
}

// AssociationSetupRequest is a parsed PFCP Association Setup Request per
// TS 29.244 Rel-15 Table 7.4.4.1-1.
type AssociationSetupRequest struct {
	Header
	NodeID             *ie.IE // M per Table 7.4.4.1-1
	RecoveryTimeStamp  *ie.IE // M per Table 7.4.4.1-1
	CPFunctionFeatures *ie.IE // C per Table 7.4.4.1-1: "present if the CP function sends this message and ... supports at least one CP feature" — not sent this phase (no CP features defined/used yet)
}

// ParseAssociationSetupRequest decodes raw PFCP bytes.
func ParseAssociationSetupRequest(b []byte) (*AssociationSetupRequest, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if h.HasSEID {
		return nil, fmt.Errorf("AssociationSetupRequest: S flag must be 0 for node-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeAssociationSetupRequest {
		return nil, fmt.Errorf("AssociationSetupRequest: wrong message type %d (want %d)", h.MessageType, MsgTypeAssociationSetupRequest)
	}
	req := &AssociationSetupRequest{
		Header:             h,
		NodeID:             ie.Find(ies, ie.TypeNodeID),
		RecoveryTimeStamp:  ie.Find(ies, ie.TypeRecoveryTimeStamp),
		CPFunctionFeatures: ie.Find(ies, ie.TypeCPFunctionFeatures),
	}
	if req.NodeID == nil {
		return nil, fmt.Errorf("AssociationSetupRequest: missing mandatory Node ID IE (Table 7.4.4.1-1)")
	}
	if req.RecoveryTimeStamp == nil {
		return nil, fmt.Errorf("AssociationSetupRequest: missing mandatory Recovery Time Stamp IE (Table 7.4.4.1-1)")
	}
	return req, nil
}

// MarshalAssociationSetupRequest builds an Association Setup Request.
func MarshalAssociationSetupRequest(seq uint32, nodeID *ie.IE, recoveryTimeStamp uint32) ([]byte, error) {
	h := Header{Version: pfcpVersion, MessageType: MsgTypeAssociationSetupRequest, SequenceNumber: seq}
	return Marshal(h, []*ie.IE{nodeID, ie.NewRecoveryTimeStamp(recoveryTimeStamp)})
}

// AssociationSetupResponse is a parsed PFCP Association Setup Response
// per TS 29.244 Rel-15 Table 7.4.4.2-1.
type AssociationSetupResponse struct {
	Header
	NodeID             *ie.IE // M per Table 7.4.4.2-1
	Cause              *ie.IE // M per Table 7.4.4.2-1
	RecoveryTimeStamp  *ie.IE // M per Table 7.4.4.2-1
	UPFunctionFeatures *ie.IE // C per Table 7.4.4.2-1: "present if the UP function sends this message and ... supports at least one UP feature" — the UPF always sends FTUP this phase, see internal/upf/pfcpserver.
}

// ParseAssociationSetupResponse decodes raw PFCP bytes.
func ParseAssociationSetupResponse(b []byte) (*AssociationSetupResponse, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if h.HasSEID {
		return nil, fmt.Errorf("AssociationSetupResponse: S flag must be 0 for node-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeAssociationSetupResponse {
		return nil, fmt.Errorf("AssociationSetupResponse: wrong message type %d (want %d)", h.MessageType, MsgTypeAssociationSetupResponse)
	}
	resp := &AssociationSetupResponse{
		Header:             h,
		NodeID:             ie.Find(ies, ie.TypeNodeID),
		Cause:              ie.Find(ies, ie.TypeCause),
		RecoveryTimeStamp:  ie.Find(ies, ie.TypeRecoveryTimeStamp),
		UPFunctionFeatures: ie.Find(ies, ie.TypeUPFunctionFeatures),
	}
	if resp.NodeID == nil {
		return nil, fmt.Errorf("AssociationSetupResponse: missing mandatory Node ID IE (Table 7.4.4.2-1)")
	}
	if resp.Cause == nil {
		return nil, fmt.Errorf("AssociationSetupResponse: missing mandatory Cause IE (Table 7.4.4.2-1)")
	}
	if resp.RecoveryTimeStamp == nil {
		return nil, fmt.Errorf("AssociationSetupResponse: missing mandatory Recovery Time Stamp IE (Table 7.4.4.2-1)")
	}
	return resp, nil
}

// MarshalAssociationSetupResponse builds an Association Setup Response.
func MarshalAssociationSetupResponse(req *AssociationSetupRequest, cause uint8, nodeID *ie.IE, recoveryTimeStamp uint32, upFeatures *ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, MessageType: MsgTypeAssociationSetupResponse, SequenceNumber: req.SequenceNumber}
	ies := []*ie.IE{nodeID, ie.NewCause(cause), ie.NewRecoveryTimeStamp(recoveryTimeStamp)}
	if upFeatures != nil {
		ies = append(ies, upFeatures)
	}
	return Marshal(h, ies)
}

// ── Session-level messages ───────────────────────────────────────────────

// SessionEstablishmentRequest is a parsed PFCP Session Establishment
// Request per TS 29.244 Rel-15 Table 7.5.2.1-1. Session-level (S=1); the
// initial request's header SEID must be 0 per §7.2.2.4.2 ("PFCP Session
// Establishment Request message on Sxa/Sxb/Sxc" is explicitly listed
// among the SEID=0 cases).
type SessionEstablishmentRequest struct {
	Header
	NodeID     *ie.IE   // M per Table 7.5.2.1-1
	CPFSEID    *ie.IE   // M per Table 7.5.2.1-1 ("CP F-SEID")
	CreatePDRs []*ie.IE // M, at least 1, per Table 7.5.2.1-1
	CreateFARs []*ie.IE // M, at least 1, per Table 7.5.2.1-1
	// CreateQERs is C per Table 7.5.2.1-1 (Stage B Phase 7): "This IE shall
	// be present if a QoS enforcement or QoS marking action shall be
	// applied to packets matching one or more PDR(s) of this PFCP
	// session." May be empty/nil — a session with no QoS enforcement
	// (e.g. a test double, or a future access type that opts out) is
	// still a valid Session Establishment Request.
	CreateQERs []*ie.IE
	// CreateURRs is C per Table 7.5.2.1-1 (Stage C Phase 10): "This IE
	// shall be present if the CP function requests the UP function to
	// create a new URR" — a session with no usage-reporting/charging
	// requirement (e.g. a test double) is still a valid Session
	// Establishment Request without one.
	CreateURRs []*ie.IE
	// CreateTrafficEndpoints is C per Table 7.5.2.1-1: "This IE may be
	// present if the UP function has indicated support of PDI
	// optimization." (audit C-4).
	CreateTrafficEndpoints []*ie.IE
}

// ParseSessionEstablishmentRequest decodes raw PFCP bytes.
func ParseSessionEstablishmentRequest(b []byte) (*SessionEstablishmentRequest, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionEstablishmentRequest: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionEstablishmentRequest {
		return nil, fmt.Errorf("SessionEstablishmentRequest: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionEstablishmentRequest)
	}
	if h.SEID != 0 {
		return nil, fmt.Errorf("SessionEstablishmentRequest: initial SEID must be 0, got %d (§7.2.2.4.2)", h.SEID)
	}
	req := &SessionEstablishmentRequest{
		Header:     h,
		NodeID:     ie.Find(ies, ie.TypeNodeID),
		CPFSEID:    ie.Find(ies, ie.TypeFSEID),
		CreatePDRs: ie.FindAll(ies, ie.TypeCreatePDR),
		CreateFARs: ie.FindAll(ies, ie.TypeCreateFAR),
		CreateQERs: ie.FindAll(ies, ie.TypeCreateQER),
		CreateURRs: ie.FindAll(ies, ie.TypeCreateURR),

		CreateTrafficEndpoints: ie.FindAll(ies, ie.TypeCreateTrafficEndpoint),
	}
	if req.NodeID == nil {
		return nil, fmt.Errorf("SessionEstablishmentRequest: missing mandatory Node ID IE (Table 7.5.2.1-1)")
	}
	if req.CPFSEID == nil {
		return nil, fmt.Errorf("SessionEstablishmentRequest: missing mandatory CP F-SEID IE (Table 7.5.2.1-1)")
	}
	if len(req.CreatePDRs) == 0 {
		return nil, fmt.Errorf("SessionEstablishmentRequest: missing mandatory Create PDR IE (Table 7.5.2.1-1)")
	}
	if len(req.CreateFARs) == 0 {
		return nil, fmt.Errorf("SessionEstablishmentRequest: missing mandatory Create FAR IE (Table 7.5.2.1-1)")
	}
	return req, nil
}

// MarshalSessionEstablishmentRequest builds a Session Establishment
// Request. Header SEID is always 0 per §7.2.2.4.2. createQERs may be nil
// (Create QER is C per Table 7.5.2.1-1, see SessionEstablishmentRequest's
// doc comment). extra carries further C-IEs, e.g. Create Traffic Endpoint.
func MarshalSessionEstablishmentRequest(seq uint32, nodeID, cpFSEID *ie.IE, createPDRs, createFARs, createQERs, createURRs []*ie.IE, extra ...*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: 0, MessageType: MsgTypeSessionEstablishmentRequest, SequenceNumber: seq}
	ies := make([]*ie.IE, 0, 2+len(createPDRs)+len(createFARs)+len(createQERs)+len(createURRs))
	ies = append(ies, nodeID, cpFSEID)
	ies = append(ies, createPDRs...)
	ies = append(ies, createFARs...)
	ies = append(ies, createQERs...)
	ies = append(ies, createURRs...)
	ies = append(ies, extra...)
	return Marshal(h, ies)
}

// SessionEstablishmentResponse is a parsed PFCP Session Establishment
// Response per TS 29.244 Rel-15 Table 7.5.3.1-1.
type SessionEstablishmentResponse struct {
	Header
	NodeID      *ie.IE   // M per Table 7.5.3.1-1
	Cause       *ie.IE   // M per Table 7.5.3.1-1
	UPFSEID     *ie.IE   // C per Table 7.5.3.1-1: "shall be present if the cause is set to 'Request accepted (success)'"
	CreatedPDRs []*ie.IE // C per Table 7.5.3.1-1: "present if the cause is set to 'success' and the UP function was requested to allocate the local F-TEID for the PDR"
	// FailedRuleID is C per Table 7.5.3.1-1: "This IE shall be included if
	// the Cause IE indicates a rejection due to a rule creation or
	// modification failure." Parsed when present, never required (C1).
	FailedRuleID *ie.IE
	// CreatedTrafficEndpoints is C per Table 7.5.3.1-1: "This IE shall be
	// present if the cause is set to "success" and the UP function was
	// requested to allocate a local F-TEID in a Create Traffic Endpoint
	// IE." (audit C-4).
	CreatedTrafficEndpoints []*ie.IE
}

// ParseSessionEstablishmentResponse decodes raw PFCP bytes.
func ParseSessionEstablishmentResponse(b []byte) (*SessionEstablishmentResponse, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionEstablishmentResponse: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionEstablishmentResponse {
		return nil, fmt.Errorf("SessionEstablishmentResponse: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionEstablishmentResponse)
	}
	resp := &SessionEstablishmentResponse{
		Header:       h,
		NodeID:       ie.Find(ies, ie.TypeNodeID),
		Cause:        ie.Find(ies, ie.TypeCause),
		UPFSEID:      ie.Find(ies, ie.TypeFSEID),
		CreatedPDRs:  ie.FindAll(ies, ie.TypeCreatedPDR),
		FailedRuleID: ie.Find(ies, ie.TypeFailedRuleID),

		CreatedTrafficEndpoints: ie.FindAll(ies, ie.TypeCreatedTrafficEndpoint),
	}
	if resp.NodeID == nil {
		return nil, fmt.Errorf("SessionEstablishmentResponse: missing mandatory Node ID IE (Table 7.5.3.1-1)")
	}
	if resp.Cause == nil {
		return nil, fmt.Errorf("SessionEstablishmentResponse: missing mandatory Cause IE (Table 7.5.3.1-1)")
	}
	// C11: C-IE on success path per Table 7.5.3.1-1's condition text quoted above.
	if causeVal, _ := resp.Cause.CauseValue(); causeVal == ie.CauseRequestAccepted {
		if resp.UPFSEID == nil {
			return nil, fmt.Errorf("SessionEstablishmentResponse: missing UP F-SEID IE on success (Table 7.5.3.1-1)")
		}
	}
	return resp, nil
}

// MarshalSessionEstablishmentResponse builds a Session Establishment
// Response. peerSEID is the header SEID to use — the CP's F-SEID's SEID
// value from the request (the response is still node-addressed-by-CP-SEID
// per §7.2.2.4.2's general rule that the header SEID identifies a session
// endpoint "in the receiving" entity; for the initial response the CP has
// no UP-assigned SEID to receive on yet — vectorcore-sgw's own
// SessionEstablishmentResponse leaves the header SEID as whatever the
// caller supplies, matching this).
//
// extra carries further response IEs, e.g. the Failed Rule ID a Cause of
// "Rule creation/modification Failure" requires (Table 7.5.3.1-1).
func MarshalSessionEstablishmentResponse(seq uint32, headerSEID uint64, cause uint8, nodeID *ie.IE, upFSEID *ie.IE, createdPDRs []*ie.IE, extra ...*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionEstablishmentResponse, SequenceNumber: seq}
	ies := []*ie.IE{nodeID, ie.NewCause(cause)}
	if upFSEID != nil {
		ies = append(ies, upFSEID)
	}
	ies = append(ies, createdPDRs...)
	ies = append(ies, extra...)
	return Marshal(h, ies)
}

// SessionModificationRequest is a parsed PFCP Session Modification
// Request per TS 29.244 Rel-15 Table 7.5.4.1-1. All IEs are C — "Table
// 7.5.4.1-1 has no M-IEs" (confirmed against docs/specs/29244-fa0.docx).
// CreatePDRs/CreateFARs/CreateQERs and RemovePDRs/RemoveFARs/RemoveQERs
// (Stage B Phase 8 — dedicated bearer add/remove) are additive to Phase
// 3's original UpdateFARs-only scope: Table 7.5.4.1-1 lists all of these
// as C, "This IE shall be present if the CP function requests the UP
// function to create/remove a new/existing PDR/FAR/QER" (quoted per C18,
// extracted from docs/specs/29244-fa0.docx). UpdateQERs (Stage C Phase
// 9b — RAR-driven default-bearer QoS re-provisioning) is C per the same
// table: "This IE shall be present if QER(s) previously created for the
// PFCP session need to be modified."
type SessionModificationRequest struct {
	Header
	UpdateFARs []*ie.IE
	UpdateQERs []*ie.IE
	CreatePDRs []*ie.IE
	CreateFARs []*ie.IE
	CreateQERs []*ie.IE
	RemovePDRs []*ie.IE
	RemoveFARs []*ie.IE
	RemoveQERs []*ie.IE
	// CreateURRs/UpdateURRs/RemoveURRs (Stage C Phase 10): all C per Table
	// 7.5.4.1-1, same "present if the CP function requests create/modify/
	// remove" condition text as the PDR/FAR/QER siblings above. UpdateURRs
	// is how a Gy CCA-U's Granted-Service-Unit becomes a new PFCP Volume
	// Quota on an existing URR.
	CreateURRs []*ie.IE
	UpdateURRs []*ie.IE
	RemoveURRs []*ie.IE
	// CreateTrafficEndpoints/RemoveTrafficEndpoints are C per Table
	// 7.5.4.1-1 (audit C-4): Create Traffic Endpoint "When present this
	// IE shall contain the information associated with the Traffic
	// Endpoint to be created, if the UP function has indicated support of
	// PDI optimization"; Remove Traffic Endpoint "All the PDRs that refer
	// to the removed Traffic Endpoint shall be deleted."
	CreateTrafficEndpoints []*ie.IE
	RemoveTrafficEndpoints []*ie.IE
}

// ParseSessionModificationRequest decodes raw PFCP bytes.
func ParseSessionModificationRequest(b []byte) (*SessionModificationRequest, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionModificationRequest: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionModificationRequest {
		return nil, fmt.Errorf("SessionModificationRequest: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionModificationRequest)
	}
	return &SessionModificationRequest{
		Header:     h,
		UpdateFARs: ie.FindAll(ies, ie.TypeUpdateFAR),
		UpdateQERs: ie.FindAll(ies, ie.TypeUpdateQER),
		CreatePDRs: ie.FindAll(ies, ie.TypeCreatePDR),
		CreateFARs: ie.FindAll(ies, ie.TypeCreateFAR),
		CreateQERs: ie.FindAll(ies, ie.TypeCreateQER),
		RemovePDRs: ie.FindAll(ies, ie.TypeRemovePDR),
		RemoveFARs: ie.FindAll(ies, ie.TypeRemoveFAR),
		RemoveQERs: ie.FindAll(ies, ie.TypeRemoveQER),
		CreateURRs: ie.FindAll(ies, ie.TypeCreateURR),
		UpdateURRs: ie.FindAll(ies, ie.TypeUpdateURR),
		RemoveURRs: ie.FindAll(ies, ie.TypeRemoveURR),

		CreateTrafficEndpoints: ie.FindAll(ies, ie.TypeCreateTrafficEndpoint),
		RemoveTrafficEndpoints: ie.FindAll(ies, ie.TypeRemoveTrafficEndpoint),
	}, nil
}

// SessionModificationRequestParams is the additive (Stage B Phase 8)
// content of a Session Modification Request beyond Phase 3's
// updateFARs-only scope.
type SessionModificationRequestParams struct {
	UpdateFARs []*ie.IE
	UpdateQERs []*ie.IE
	CreatePDRs []*ie.IE
	CreateFARs []*ie.IE
	CreateQERs []*ie.IE
	RemovePDRs []*ie.IE
	RemoveFARs []*ie.IE
	RemoveQERs []*ie.IE
	CreateURRs []*ie.IE
	UpdateURRs []*ie.IE
	RemoveURRs []*ie.IE

	CreateTrafficEndpoints []*ie.IE
	RemoveTrafficEndpoints []*ie.IE
}

// MarshalSessionModificationRequest builds a Session Modification
// Request. headerSEID is the UP-SEID assigned at establishment. Kept as
// the original updateFARs-only signature for Phase 3 callers (Modify
// Bearer's eNB-TEID FAR update) — see
// MarshalSessionModificationRequestFull for the Phase 8 superset.
func MarshalSessionModificationRequest(seq uint32, headerSEID uint64, updateFARs []*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionModificationRequest, SequenceNumber: seq}
	return Marshal(h, updateFARs)
}

// MarshalSessionModificationRequestFull builds a Session Modification
// Request carrying any combination of Update/Create/Remove PDR/FAR/QER
// (Stage B Phase 8 — dedicated bearer add via Create*, remove via
// Remove*).
func MarshalSessionModificationRequestFull(seq uint32, headerSEID uint64, p SessionModificationRequestParams) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionModificationRequest, SequenceNumber: seq}
	var ies []*ie.IE
	ies = append(ies, p.CreateTrafficEndpoints...)
	ies = append(ies, p.RemoveTrafficEndpoints...)
	ies = append(ies, p.UpdateFARs...)
	ies = append(ies, p.UpdateQERs...)
	ies = append(ies, p.CreatePDRs...)
	ies = append(ies, p.CreateFARs...)
	ies = append(ies, p.CreateQERs...)
	ies = append(ies, p.RemovePDRs...)
	ies = append(ies, p.RemoveFARs...)
	ies = append(ies, p.RemoveQERs...)
	ies = append(ies, p.CreateURRs...)
	ies = append(ies, p.UpdateURRs...)
	ies = append(ies, p.RemoveURRs...)
	return Marshal(h, ies)
}

// SessionModificationResponse is a parsed PFCP Session Modification
// Response per TS 29.244 Rel-15 Table 7.5.5.1-1. CreatedPDRs (Stage B
// Phase 8) is C: "This IE shall be present if the cause is set to
// 'success', new PDR(s) were requested to be created and the UP function
// was requested to allocate the local F-TEID for the PDR(s)" (quoted per
// C18, extracted from docs/specs/29244-fa0.docx — same conditionality
// pattern as SessionEstablishmentResponse.CreatedPDRs).
type SessionModificationResponse struct {
	Header
	Cause       *ie.IE   // M per Table 7.5.5.1-1
	CreatedPDRs []*ie.IE // C per Table 7.5.5.1-1, quoted above
	// FailedRuleID is C per Table 7.5.5.1-1: "This IE shall be included if
	// the Cause IE indicates a rejection due to a rule creation or
	// modification failure." Parsed when present, never required (C1).
	FailedRuleID *ie.IE
	// CreatedTrafficEndpoints is C per Table 7.5.5.1-1: "Created/Updated
	// Traffic Endpoint ... This IE shall be present if the cause is set
	// to "success", Traffic Endpoint(s) were requested to be created or
	// updated, and the UP function was requested to allocate the local
	// F-TEID for the Traffic Endpoint(s)." (audit C-4).
	CreatedTrafficEndpoints []*ie.IE
}

// ParseSessionModificationResponse decodes raw PFCP bytes.
func ParseSessionModificationResponse(b []byte) (*SessionModificationResponse, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionModificationResponse: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionModificationResponse {
		return nil, fmt.Errorf("SessionModificationResponse: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionModificationResponse)
	}
	resp := &SessionModificationResponse{
		Header:       h,
		Cause:        ie.Find(ies, ie.TypeCause),
		CreatedPDRs:  ie.FindAll(ies, ie.TypeCreatedPDR),
		FailedRuleID: ie.Find(ies, ie.TypeFailedRuleID),

		CreatedTrafficEndpoints: ie.FindAll(ies, ie.TypeCreatedTrafficEndpoint),
	}
	if resp.Cause == nil {
		return nil, fmt.Errorf("SessionModificationResponse: missing mandatory Cause IE (Table 7.5.5.1-1)")
	}
	return resp, nil
}

// MarshalSessionModificationResponse builds a Session Modification
// Response. createdPDRs may be nil (C — see SessionModificationResponse's
// doc comment); kept variadic-free for the original Phase 3 no-arg
// callers via MarshalSessionModificationResponseWithCreatedPDRs below.
//
// extra carries further response IEs, e.g. the Failed Rule ID a Cause of
// "Rule creation/modification Failure" requires (Table 7.5.5.1-1).
func MarshalSessionModificationResponse(seq uint32, headerSEID uint64, cause uint8, extra ...*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionModificationResponse, SequenceNumber: seq}
	return Marshal(h, append([]*ie.IE{ie.NewCause(cause)}, extra...))
}

// MarshalSessionModificationResponseWithCreatedPDRs builds a Session
// Modification Response that also reports newly allocated PDR F-TEIDs
// (Stage B Phase 8 — the dedicated bearer's UPF-allocated uplink TEID).
// createdPDRs may also carry Created Traffic Endpoint IEs (audit C-4).
func MarshalSessionModificationResponseWithCreatedPDRs(seq uint32, headerSEID uint64, cause uint8, createdPDRs []*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionModificationResponse, SequenceNumber: seq}
	ies := []*ie.IE{ie.NewCause(cause)}
	ies = append(ies, createdPDRs...)
	return Marshal(h, ies)
}

// SessionDeletionRequest is a PFCP Session Deletion Request per TS 29.244
// Rel-15 Table 7.5.6-1 — the table has no IEs (confirmed against
// docs/specs/29244-fa0.docx: the IE list is empty).
type SessionDeletionRequest struct {
	Header
}

// ParseSessionDeletionRequest decodes raw PFCP bytes.
func ParseSessionDeletionRequest(b []byte) (*SessionDeletionRequest, error) {
	h, _, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionDeletionRequest: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionDeletionRequest {
		return nil, fmt.Errorf("SessionDeletionRequest: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionDeletionRequest)
	}
	return &SessionDeletionRequest{Header: h}, nil
}

// MarshalSessionDeletionRequest builds a Session Deletion Request.
// headerSEID is the UP-SEID assigned at establishment.
func MarshalSessionDeletionRequest(seq uint32, headerSEID uint64) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionDeletionRequest, SequenceNumber: seq}
	return Marshal(h, nil)
}

// SessionDeletionResponse is a parsed PFCP Session Deletion Response per
// TS 29.244 Rel-15 Table 7.5.7.1-1.
type SessionDeletionResponse struct {
	Header
	Cause *ie.IE // M per Table 7.5.7.1-1
	// UsageReports are the type-79 Usage Report IEs — Table 7.5.7.1-1:
	// "Usage Report | C | This IE shall be present if a URR had been
	// provisioned in the UP function for the PFCP session being deleted
	// and traffic usage measurements for that URR are available at the UP
	// function. Several IEs within the same IE type may be present to
	// represent a list of Usage Reports." Not required present (C1).
	UsageReports []*ie.IE
}

// ParseSessionDeletionResponse decodes raw PFCP bytes.
func ParseSessionDeletionResponse(b []byte) (*SessionDeletionResponse, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionDeletionResponse: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionDeletionResponse {
		return nil, fmt.Errorf("SessionDeletionResponse: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionDeletionResponse)
	}
	resp := &SessionDeletionResponse{Header: h, Cause: ie.Find(ies, ie.TypeCause), UsageReports: ie.FindAll(ies, ie.TypeUsageReportDeletion)}
	if resp.Cause == nil {
		return nil, fmt.Errorf("SessionDeletionResponse: missing mandatory Cause IE (Table 7.5.7.1-1)")
	}
	return resp, nil
}

// MarshalSessionDeletionResponse builds a Session Deletion Response.
// usageReports are type-79 Usage Report IEs (ie.NewUsageReportDeletion),
// one per URR provisioned in the deleted session — see
// SessionDeletionResponse.UsageReports.
func MarshalSessionDeletionResponse(seq uint32, headerSEID uint64, cause uint8, usageReports ...*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionDeletionResponse, SequenceNumber: seq}
	return Marshal(h, append([]*ie.IE{ie.NewCause(cause)}, usageReports...))
}

// SessionReportRequest is a parsed PFCP Session Report Request per TS
// 29.244 Rel-15 Table 7.5.8-1 (Stage C Phase 10). Unlike every other
// session-level message in this file, this one is UP-function-initiated:
// the UPF sends it to report URR usage to the SMF, addressed with the
// header SEID set to the CP's own F-SEID (internal/upf/pfcpserver.
// Session.CPSEID) — the general PFCP rule that the header SEID identifies
// the session at the *receiving* entity (§7.2.2.4.2), which here is the
// SMF. Scope cut per internal/pfcp/ie/urr.go's package doc comment: this
// project only ever sends Report Type=USAR with Usage Report(s); Downlink
// Data Report and Error Indication Report (also C per Table 7.5.8-1) are
// never produced or expected.
type SessionReportRequest struct {
	Header
	ReportType   *ie.IE   // M per Table 7.5.8-1
	UsageReports []*ie.IE // C per Table 7.5.8-1: "shall be present if the Report Type indicates a Usage Report"
}

// ParseSessionReportRequest decodes raw PFCP bytes.
func ParseSessionReportRequest(b []byte) (*SessionReportRequest, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionReportRequest: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionReportRequest {
		return nil, fmt.Errorf("SessionReportRequest: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionReportRequest)
	}
	req := &SessionReportRequest{
		Header:       h,
		ReportType:   ie.Find(ies, ie.TypeReportType),
		UsageReports: ie.FindAll(ies, ie.TypeUsageReport),
	}
	if req.ReportType == nil {
		return nil, fmt.Errorf("SessionReportRequest: missing mandatory Report Type IE (Table 7.5.8-1)")
	}
	// C11: C-IE required when Report Type indicates the corresponding
	// report — this project only ever sets USAR, so a USAR-flagged
	// request with no Usage Report IE is malformed.
	if isUsar, _ := req.ReportType.ReportTypeIsUsageReport(); isUsar && len(req.UsageReports) == 0 {
		return nil, fmt.Errorf("SessionReportRequest: Report Type indicates Usage Report but no Usage Report IE present (Table 7.5.8-1)")
	}
	return req, nil
}

// MarshalSessionReportRequest builds a Session Report Request. headerSEID
// is the CP's own F-SEID for this session (Session.CPSEID).
func MarshalSessionReportRequest(seq uint32, headerSEID uint64, reportType *ie.IE, usageReports []*ie.IE) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionReportRequest, SequenceNumber: seq}
	ies := make([]*ie.IE, 0, 1+len(usageReports))
	ies = append(ies, reportType)
	ies = append(ies, usageReports...)
	return Marshal(h, ies)
}

// SessionReportResponse is a parsed PFCP Session Report Response per TS
// 29.244 Rel-15 Table 7.5.9.1-1. Update BAR and PFCPSRRsp-Flags (both C)
// are not implemented — no BAR/buffering support this phase (see
// internal/pfcp/ie's package doc comment).
type SessionReportResponse struct {
	Header
	Cause *ie.IE // M per Table 7.5.9.1-1
}

// ParseSessionReportResponse decodes raw PFCP bytes.
func ParseSessionReportResponse(b []byte) (*SessionReportResponse, error) {
	h, ies, err := Parse(b)
	if err != nil {
		return nil, err
	}
	if !h.HasSEID {
		return nil, fmt.Errorf("SessionReportResponse: S flag must be 1 for session-level messages (§7.2.2.4.1)")
	}
	if h.MessageType != MsgTypeSessionReportResponse {
		return nil, fmt.Errorf("SessionReportResponse: wrong message type %d (want %d)", h.MessageType, MsgTypeSessionReportResponse)
	}
	resp := &SessionReportResponse{Header: h, Cause: ie.Find(ies, ie.TypeCause)}
	if resp.Cause == nil {
		return nil, fmt.Errorf("SessionReportResponse: missing mandatory Cause IE (Table 7.5.9.1-1)")
	}
	return resp, nil
}

// MarshalSessionReportResponse builds a Session Report Response.
// headerSEID echoes the request's own header SEID (the CP's F-SEID) —
// per §7.2.2.4.2's rule, unchanged by request/response direction.
func MarshalSessionReportResponse(seq uint32, headerSEID uint64, cause uint8) ([]byte, error) {
	h := Header{Version: pfcpVersion, HasSEID: true, SEID: headerSEID, MessageType: MsgTypeSessionReportResponse, SequenceNumber: seq}
	return Marshal(h, []*ie.IE{ie.NewCause(cause)})
}
