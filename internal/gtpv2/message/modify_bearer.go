// modify_bearer.go implements Modify Bearer Request/Response per TS
// 29.274 Rel-15 §7.2.7/§7.2.8. See
// docs/compliance/phase2-s5s8c-session-lifecycle.md and
// docs/compliance/m1-modify-bearer.md.
package message

import "vectorcore-upf/internal/gtpv2/ie"

// ModifyBearerRequest per TS 29.274 Rel-15 Table 7.2.7-1. Every field here
// is C or CO in the table — none are rejected if absent (matches
// vectorcore-sgw's own ParseModifyBearerRequest doc comment; §7.2.7: "The
// PGW should not consider a Modify Bearer Request with zero IE as an
// error").
type ModifyBearerRequest struct {
	Header Header
	// FTEID is the Sender F-TEID for Control Plane (instance 0): "The new
	// SGW shall include this IE on the S5 and S8 interfaces for a
	// TAU/RAU/Handover with a SGW change."
	FTEID *ie.IE
	// BearerContexts are the "Bearer Contexts to be modified" (instance 0).
	BearerContexts []*ie.IE
	// BearerContextsToBeRemoved are the "Bearer Contexts to be removed"
	// (instance 1, audit M-1).
	BearerContextsToBeRemoved []*ie.IE
	// SecondaryRATUsageDataReports (audit M-1): "Secondary RAT Usage Data
	// Report | CO | ... Several IEs with the same type and instance value
	// may be included, to represent multiple usage data reports." Instance 0.
	SecondaryRATUsageDataReports []*ie.IE
	Indication                   *ie.IE
	Recovery                     *ie.IE
}

// ParseModifyBearerRequest decodes a Modify Bearer Request. No mandatory
// IEs per Table 7.2.7-1. A repeated single IE keeps its first occurrence:
// §7.7.10 "only the contents of the information element appearing first
// shall be handled and all subsequent repetitions of the information
// element shall be ignored". IEs at an instance the table does not define
// are skipped (§7.7.9).
func ParseModifyBearerRequest(h Header, ies []*ie.IE) *ModifyBearerRequest {
	req := &ModifyBearerRequest{Header: h}
	for _, i := range ies {
		switch i.Type {
		case ie.TypeFTEID:
			if i.Instance == 0 && req.FTEID == nil {
				req.FTEID = i
			}
		case ie.TypeBearerContext:
			switch i.Instance {
			case 0:
				req.BearerContexts = append(req.BearerContexts, i)
			case 1:
				req.BearerContextsToBeRemoved = append(req.BearerContextsToBeRemoved, i)
			}
		case ie.TypeSecondaryRATUsageDataReport:
			if i.Instance == 0 {
				req.SecondaryRATUsageDataReports = append(req.SecondaryRATUsageDataReports, i)
			}
		case ie.TypeIndication:
			if req.Indication == nil {
				req.Indication = i
			}
		case ie.TypeRecovery:
			if req.Recovery == nil {
				req.Recovery = i
			}
		}
	}
	return req
}

// MarshalModifyBearerResponse encodes a Modify Bearer Response per Table
// 7.2.8-1. peerTEID is the SGW's S5/S8-C control TEID — per rule C4, this
// is the session's stored SGWControlFTEID.TEID, not the request header
// TEID (which on this message is *our own* TEID, since the SGW addresses
// requests to us using the TEID we allocated in the Create Session
// Response). extra are the response's other IEs (MSISDN, Bearer Contexts
// modified / marked for removal), placed after the Cause and before
// Recovery.
func MarshalModifyBearerResponse(req *ModifyBearerRequest, peerTEID uint32, cause uint8, recovery *ie.IE, extra ...*ie.IE) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeModifyBearerResponse,
		TEID:           peerTEID,
		SequenceNumber: req.Header.SequenceNumber,
	}
	ies := []*ie.IE{ie.NewCause(cause, 0, 0, 0, nil)}
	ies = append(ies, extra...)
	if recovery != nil {
		ies = append(ies, recovery)
	}
	return Marshal(h, ies)
}
