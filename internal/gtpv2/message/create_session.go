// create_session.go implements Create Session Request/Response per TS
// 29.274 Rel-15 §7.2.1/§7.2.2. See
// docs/compliance/phase2-s5s8c-session-lifecycle.md for the spec-review
// constant inventory and IE-conditionality citations.
package message

import (
	"fmt"

	"vectorcore-upf/internal/gtpv2/ie"
)

// CreateSessionRequest is a parsed Create Session Request. Only the IEs
// this phase uses are exposed; unrecognized IEs are silently ignored per
// general GTPv2-C forward-compatibility practice (this is a terminal
// PGW-C-role node — there is no further peer to forward unrecognized IEs
// to).
type CreateSessionRequest struct {
	Header         Header
	IMSI           *ie.IE
	MSISDN         *ie.IE
	MEI            *ie.IE
	RATType        *ie.IE
	ServingNetwork *ie.IE // opaque passthrough — not decoded, see compliance doc
	ULI            *ie.IE // opaque passthrough — not decoded, see compliance doc
	FTEID          *ie.IE // Sender F-TEID for Control Plane (instance 0) — the SGW's TEID
	APN            *ie.IE
	SelectionMode  *ie.IE
	PDNType        *ie.IE
	PAA            *ie.IE
	AMBR           *ie.IE
	PCO            *ie.IE // opaque passthrough — Phase 5 owns PCO content
	APNRestriction *ie.IE
	UETimeZone     *ie.IE
	ChargingChars  *ie.IE
	BearerContexts []*ie.IE
	Indication     *ie.IE // opaque passthrough — no flag semantics interpreted this phase
	Recovery       *ie.IE
}

// ParseCreateSessionRequest decodes a Create Session Request and validates
// mandatory IEs per TS 29.274 Rel-15 Table 7.2.1-1 (message level) and
// Table 7.2.1-2 (Bearer Context to be created).
func ParseCreateSessionRequest(h Header, ies []*ie.IE) (*CreateSessionRequest, error) {
	req := &CreateSessionRequest{Header: h}
	for _, i := range ies {
		switch i.Type {
		case ie.TypeIMSI:
			req.IMSI = i
		case ie.TypeMSISDN:
			req.MSISDN = i
		case ie.TypeMEI:
			req.MEI = i
		case ie.TypeRATType:
			req.RATType = i
		case ie.TypeServingNetwork:
			req.ServingNetwork = i
		case ie.TypeULI:
			req.ULI = i
		case ie.TypeFTEID:
			if i.Instance == 0 {
				req.FTEID = i
			}
		case ie.TypeAPN:
			req.APN = i
		case ie.TypeSelectionMode:
			req.SelectionMode = i
		case ie.TypePDNType:
			req.PDNType = i
		case ie.TypePAA:
			req.PAA = i
		case ie.TypeAMBR:
			req.AMBR = i
		case ie.TypePCO:
			req.PCO = i
		case ie.TypeAPNRestriction:
			req.APNRestriction = i
		case ie.TypeUETimeZone:
			req.UETimeZone = i
		case ie.TypeChargingChars:
			req.ChargingChars = i
		case ie.TypeBearerContext:
			if i.Instance == 0 {
				req.BearerContexts = append(req.BearerContexts, i)
			}
		case ie.TypeIndication:
			req.Indication = i
		case ie.TypeRecovery:
			req.Recovery = i
		}
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	return req, nil
}

// validate checks mandatory IEs per Table 7.2.1-1/7.2.1-2. Per this
// phase's scope (attach only, IMSI-keyed sessions — see compliance doc's
// IE-conditionality section), IMSI is required even though Table 7.2.1-1
// marks it C in the general spec (C allows MEI-only emergency-attach
// sessions, which this phase does not implement).
func (req *CreateSessionRequest) validate() error {
	if req.IMSI == nil {
		return &MissingIEError{IEType: ie.TypeIMSI, MsgType: MsgTypeCreateSessionRequest}
	}
	if req.RATType == nil {
		return &MissingIEError{IEType: ie.TypeRATType, MsgType: MsgTypeCreateSessionRequest}
	}
	if req.FTEID == nil {
		return &MissingIEError{IEType: ie.TypeFTEID, MsgType: MsgTypeCreateSessionRequest}
	}
	if req.APN == nil {
		return &MissingIEError{IEType: ie.TypeAPN, MsgType: MsgTypeCreateSessionRequest}
	}
	if req.PDNType == nil {
		return &MissingIEError{IEType: ie.TypePDNType, MsgType: MsgTypeCreateSessionRequest}
	}
	if len(req.BearerContexts) == 0 {
		return &MissingIEError{IEType: ie.TypeBearerContext, MsgType: MsgTypeCreateSessionRequest}
	}
	children, err := req.BearerContexts[0].ChildIEs()
	if err != nil || ie.FindFirst(children, ie.TypeEBI) == nil {
		return &MissingIEError{IEType: ie.TypeEBI, MsgType: MsgTypeCreateSessionRequest}
	}
	if ie.FindFirst(children, ie.TypeBearerQoS) == nil {
		return &MissingIEError{IEType: ie.TypeBearerQoS, MsgType: MsgTypeCreateSessionRequest}
	}
	return nil
}

// MissingIEError is returned when a mandatory IE is absent.
type MissingIEError struct {
	IEType  uint8
	MsgType uint8
}

func (e *MissingIEError) Error() string {
	return fmt.Sprintf("mandatory IE type %d missing in message type %d", e.IEType, e.MsgType)
}

// CreateSessionResponse fields this phase sends on the accept path, per
// TS 29.274 Rel-15 Table 7.2.2-1.
type CreateSessionResponseParams struct {
	PGWFTEID       *ie.IE // PGW S5/S8-C F-TEID (instance 1) — M-on-accept, see compliance doc
	PAA            *ie.IE
	APNRestriction *ie.IE
	BearerContext  *ie.IE // Bearer Context Created (instance 0) — M
	// PCO: C per Table 7.2.2-1 — included only when the request carried a
	// PCO and this phase has response content to offer for it (Stage A
	// Phase 5, see internal/gtpv2/pco). Absent is always valid: PCO is
	// Conditional, not Mandatory, on the response.
	PCO *ie.IE
	// APNAMBR (audit M-3): Table 7.2.2-1 "Aggregate Maximum Bit Rate
	// (APN-AMBR) | C | ... It shall be included on the S5/S8, S4/S11 and
	// S2a/S2b interfaces if the received APN-AMBR has been modified by the
	// PCRF." Instance 0.
	APNAMBR  *ie.IE
	Recovery *ie.IE // included only on first contact with this peer
}

// MarshalCreateSessionResponse builds a Create Session Response.
//
// Per TS 29.274 Rel-15 §5.5.1/rule C4, the response header TEID must be
// the SGW's TEID from its Sender F-TEID IE (instance 0) in the request —
// NOT the request header TEID, which is 0 on an initial attach (§5.5.2
// lists Create Session Request explicitly among the TEID=0 cases).
func MarshalCreateSessionResponse(req *CreateSessionRequest, cause uint8, p CreateSessionResponseParams) ([]byte, error) {
	var sgwTEID uint32
	if req.FTEID != nil {
		if f, err := req.FTEID.FTEIDValue(); err == nil {
			sgwTEID = f.TEID
		}
	}
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeCreateSessionResponse,
		TEID:           sgwTEID,
		SequenceNumber: req.Header.SequenceNumber,
	}
	ies := []*ie.IE{ie.NewCause(cause, 0, 0, 0, nil)}
	if p.PGWFTEID != nil {
		ies = append(ies, p.PGWFTEID)
	}
	if p.PAA != nil {
		ies = append(ies, p.PAA)
	}
	if p.APNRestriction != nil {
		ies = append(ies, p.APNRestriction)
	}
	if p.APNAMBR != nil {
		ies = append(ies, p.APNAMBR)
	}
	if p.BearerContext != nil {
		ies = append(ies, p.BearerContext)
	}
	if p.PCO != nil {
		ies = append(ies, p.PCO)
	}
	if p.Recovery != nil {
		ies = append(ies, p.Recovery)
	}
	return Marshal(h, ies)
}
