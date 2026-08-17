// modify_bearer.go implements Modify Bearer Request/Response per TS
// 29.274 Rel-15 §7.2.7/§7.2.8. See
// docs/compliance/phase2-s5s8c-session-lifecycle.md.
package message

import "vectorcore-upf/internal/gtpv2/ie"

// ModifyBearerRequest per TS 29.274 Rel-15 Table 7.2.7-1. Every field here
// is C in the table — none are rejected if absent (matches
// vectorcore-sgw's own ParseModifyBearerRequest doc comment).
type ModifyBearerRequest struct {
	Header         Header
	FTEID          *ie.IE   // Sender F-TEID (instance 0), if the SGW is signalling a change
	BearerContexts []*ie.IE // Bearer Context(s) to be modified (instance 0)
	Indication     *ie.IE   // opaque passthrough
	Recovery       *ie.IE
}

// ParseModifyBearerRequest decodes a Modify Bearer Request. No mandatory
// IEs per Table 7.2.7-1 in this phase's scope.
func ParseModifyBearerRequest(h Header, ies []*ie.IE) *ModifyBearerRequest {
	req := &ModifyBearerRequest{Header: h}
	for _, i := range ies {
		switch i.Type {
		case ie.TypeFTEID:
			if i.Instance == 0 {
				req.FTEID = i
			}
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
	return req
}

// MarshalModifyBearerResponse encodes a Modify Bearer Response per Table
// 7.2.8-1. peerTEID is the SGW's S5/S8-C control TEID — per rule C4, this
// is the session's stored SGWControlFTEID.TEID, not the request header
// TEID (which on this message is *our own* TEID, since the SGW addresses
// requests to us using the TEID we allocated in the Create Session
// Response).
func MarshalModifyBearerResponse(req *ModifyBearerRequest, peerTEID uint32, cause uint8, recovery *ie.IE) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeModifyBearerResponse,
		TEID:           peerTEID,
		SequenceNumber: req.Header.SequenceNumber,
	}
	ies := []*ie.IE{ie.NewCause(cause, 0, 0, 0, nil)}
	if recovery != nil {
		ies = append(ies, recovery)
	}
	return Marshal(h, ies)
}
