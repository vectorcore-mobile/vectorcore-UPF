// bearer.go implements Create/Update/Delete Bearer Request/Response per TS
// 29.274 Rel-15 §7.2.3/§7.2.4 (Create), §7.2.15/§7.2.16 (Update),
// §7.2.9.2/§7.2.10.2 (Delete) — Stage B Phase 8. This SMF plays the PGW-C
// role and is always the *initiator* of these three procedures (per this
// phase's scope — see docs/vectorcore-upf-project.md Stage B item 8), so
// only the Marshal*Request/Parse*Response direction is implemented; this
// SMF never receives a Create/Update/Delete Bearer Request from its S5/S8-C
// peer.
//
// Wire shapes verified against vectorcore-sgw's actual, running relay
// implementation (internal/sgwc/s11/bearer_handler.go), not spec text
// alone — rule C22. See
// docs/compliance/phase8-dedicated-bearers-tft.md for the specific
// functions checked and the field-level citations.
package message

import "vectorcore-upf/internal/gtpv2/ie"

// ── Create Bearer ──────────────────────────────────────────────────────

// MarshalCreateBearerRequest builds a Create Bearer Request per TS 29.274
// Rel-15 Table 7.2.3-1 (message level: LBI is M, Bearer Contexts is M) and
// Table 7.2.3-2 (per Bearer Context, S5/S8 column — verified against
// vectorcore-sgw's prepareCreateBearerRelay/handleCreateBearer: EBI
// (instance 0) M, set to 0; Bearer QoS (instance 0) M; Bearer TFT
// (instance 0) M; S5/8-U PGW F-TEID (instance 1) C, required in practice
// for the peer to build its own uplink FAR). teid is the SGW's S5/S8-C
// TEID for this session (session.SGWControlFTEID.TEID per rule C4's
// "response/request TEID = peer's TEID" framing, applied to an
// SMF-initiated request rather than a response).
func MarshalCreateBearerRequest(teid uint32, seq uint32, lbi uint8, bearerContexts ...*ie.IE) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeCreateBearerRequest,
		TEID:           teid,
		SequenceNumber: seq,
	}
	ies := make([]*ie.IE, 0, 1+len(bearerContexts))
	ies = append(ies, ie.NewEBI(lbi)) // LBI: IE Type = EBI per Table 7.2.3-1's "IE Type" column
	ies = append(ies, bearerContexts...)
	return Marshal(h, ies)
}

// CreateBearerResponse is a parsed Create Bearer Response — untrusted
// network input from the SGW (this SMF is the request initiator).
type CreateBearerResponse struct {
	Header         Header
	Cause          *ie.IE
	BearerContexts []*ie.IE
}

// ParseCreateBearerResponse decodes a Create Bearer Response and validates
// mandatory IEs per TS 29.274 Rel-15 Table 7.2.4-1 (Cause: M) and Table
// 7.2.4-2 (each Bearer Context: EBI M, Cause M — verified against
// vectorcore-sgw's validateCreateBearerResponseResults, which cites the
// same two tables for the same two per-context M-IEs).
func ParseCreateBearerResponse(h Header, ies []*ie.IE) (*CreateBearerResponse, error) {
	resp := &CreateBearerResponse{Header: h}
	resp.Cause = ie.FindFirst(ies, ie.TypeCause)
	resp.BearerContexts = ie.FindAll(ies, ie.TypeBearerContext)
	if resp.Cause == nil {
		return nil, &MissingIEError{IEType: ie.TypeCause, MsgType: MsgTypeCreateBearerResponse}
	}
	for _, bc := range resp.BearerContexts {
		children, err := bc.ChildIEs()
		if err != nil {
			return nil, &MissingIEError{IEType: ie.TypeBearerContext, MsgType: MsgTypeCreateBearerResponse}
		}
		if ie.FindFirst(children, ie.TypeEBI) == nil {
			return nil, &MissingIEError{IEType: ie.TypeEBI, MsgType: MsgTypeCreateBearerResponse}
		}
		if ie.FindFirst(children, ie.TypeCause) == nil {
			return nil, &MissingIEError{IEType: ie.TypeCause, MsgType: MsgTypeCreateBearerResponse}
		}
	}
	return resp, nil
}

// ── Update Bearer ──────────────────────────────────────────────────────

// MarshalUpdateBearerRequest builds an Update Bearer Request per TS 29.274
// Rel-15 Table 7.2.15-1: Bearer Contexts is M — verified against
// vectorcore-sgw's handleUpdateBearer, which forwards Bearer Contexts (and
// AMBR, if present) verbatim.
func MarshalUpdateBearerRequest(teid uint32, seq uint32, bearerContexts ...*ie.IE) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeUpdateBearerRequest,
		TEID:           teid,
		SequenceNumber: seq,
	}
	return Marshal(h, bearerContexts)
}

// UpdateBearerResponse is a parsed Update Bearer Response — untrusted
// network input from the SGW.
type UpdateBearerResponse struct {
	Header         Header
	Cause          *ie.IE
	BearerContexts []*ie.IE
}

// ParseUpdateBearerResponse decodes an Update Bearer Response and
// validates Cause (M) per TS 29.274 Rel-15 Table 7.2.16-1 — verified
// against vectorcore-sgw's handleUpdateBearer, which reads ubResp.Cause
// unconditionally.
func ParseUpdateBearerResponse(h Header, ies []*ie.IE) (*UpdateBearerResponse, error) {
	resp := &UpdateBearerResponse{Header: h}
	resp.Cause = ie.FindFirst(ies, ie.TypeCause)
	resp.BearerContexts = ie.FindAll(ies, ie.TypeBearerContext)
	if resp.Cause == nil {
		return nil, &MissingIEError{IEType: ie.TypeCause, MsgType: MsgTypeUpdateBearerResponse}
	}
	return resp, nil
}

// ── Delete Bearer ──────────────────────────────────────────────────────

// MarshalDeleteBearerRequest builds a Delete Bearer Request per TS 29.274
// Rel-15 Table 7.2.9.2-1: EBI(s) is the list of dedicated bearers to
// remove (flat EBI IEs, NOT wrapped in a Bearer Context — verified against
// vectorcore-sgw's handleDeleteBearer, whose dbReq.EBIs is a []*ie.IE of
// bare EBI IEs, distinct from the Bearer-Context-wrapped shape every other
// message in this file uses). ebis must be non-empty.
func MarshalDeleteBearerRequest(teid uint32, seq uint32, ebis ...uint8) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeDeleteBearerRequest,
		TEID:           teid,
		SequenceNumber: seq,
	}
	ies := make([]*ie.IE, 0, len(ebis))
	for _, ebi := range ebis {
		ies = append(ies, ie.NewEBI(ebi))
	}
	return Marshal(h, ies)
}

// DeleteBearerResponse is a parsed Delete Bearer Response — untrusted
// network input from the SGW.
type DeleteBearerResponse struct {
	Header         Header
	Cause          *ie.IE
	BearerContexts []*ie.IE // each: EBI + Cause, per TS 29.274 Table 7.2.10.2-2
}

// ParseDeleteBearerResponse decodes a Delete Bearer Response and validates
// Cause (M) per TS 29.274 Rel-15 Table 7.2.10.2-1 — verified against
// vectorcore-sgw's handleDeleteBearer, which reads dbResp.Cause
// unconditionally and treats dbResp.BearerContexts as the per-bearer
// result list (each carrying its own EBI+Cause per Table 7.2.10.2-2).
func ParseDeleteBearerResponse(h Header, ies []*ie.IE) (*DeleteBearerResponse, error) {
	resp := &DeleteBearerResponse{Header: h}
	resp.Cause = ie.FindFirst(ies, ie.TypeCause)
	resp.BearerContexts = ie.FindAll(ies, ie.TypeBearerContext)
	if resp.Cause == nil {
		return nil, &MissingIEError{IEType: ie.TypeCause, MsgType: MsgTypeDeleteBearerResponse}
	}
	return resp, nil
}
