// delete_session.go implements Delete Session Request/Response per TS
// 29.274 Rel-15 §7.2.9.1/§7.2.9.2. See
// docs/compliance/phase2-s5s8c-session-lifecycle.md.
package message

import "vectorcore-upf/internal/gtpv2/ie"

// DeleteSessionRequest per TS 29.274 Rel-15 Table 7.2.9.1-1.
type DeleteSessionRequest struct {
	Header     Header
	Cause      *ie.IE // C — present in the SGW-to-PGW direction when forwarded from the MME
	EBI        *ie.IE // Linked EPS Bearer ID — C
	Indication *ie.IE // opaque passthrough
	Recovery   *ie.IE
}

// ParseDeleteSessionRequest decodes a Delete Session Request. No mandatory
// IEs per Table 7.2.9.1-1.
func ParseDeleteSessionRequest(h Header, ies []*ie.IE) *DeleteSessionRequest {
	req := &DeleteSessionRequest{Header: h}
	for _, i := range ies {
		switch i.Type {
		case ie.TypeCause:
			req.Cause = i
		case ie.TypeEBI:
			req.EBI = i
		case ie.TypeIndication:
			req.Indication = i
		case ie.TypeRecovery:
			req.Recovery = i
		}
	}
	return req
}

// MarshalDeleteSessionResponse encodes a Delete Session Response per Table
// .1-1 (7.2.9.2-1). peerTEID is the SGW's S5/S8-C control TEID — per rule
// C4, the session's stored SGWControlFTEID.TEID (see modify_bearer.go's
// doc comment for why this isn't the request header TEID).
func MarshalDeleteSessionResponse(req *DeleteSessionRequest, peerTEID uint32, cause uint8, recovery *ie.IE) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeDeleteSessionResponse,
		TEID:           peerTEID,
		SequenceNumber: req.Header.SequenceNumber,
	}
	ies := []*ie.IE{ie.NewCause(cause, 0, 0, 0, nil)}
	if recovery != nil {
		ies = append(ies, recovery)
	}
	return Marshal(h, ies)
}
