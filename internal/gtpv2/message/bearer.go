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

import (
	"fmt"

	"vectorcore-upf/internal/gtpv2/ie"
)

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
// Rel-15 Table 7.2.15-1: "Bearer Contexts | M | This IE shall contain
// contexts related to bearers that need QoS/TFT modification ... If there
// is no QoS/TFT modification, only one IE with this type and instance
// value shall be included" and "Aggregate Maximum Bit Rate (APN-AMBR) | M
// | APN-AMBR | AMBR | 0" — audit M-3/M-15; before them it was unused and
// left out the APN-AMBR, which vectorcore-sgw's ParseUpdateBearerRequest
// rejects ("missing M-IE APN-AMBR per Table 7.2.15-1"). The SGW relays
// both verbatim (handleUpdateBearer).
func MarshalUpdateBearerRequest(teid uint32, seq uint32, apnAMBR *ie.IE, bearerContexts ...*ie.IE) ([]byte, error) {
	if apnAMBR == nil || apnAMBR.Type != ie.TypeAMBR || len(bearerContexts) == 0 {
		return nil, fmt.Errorf("message: Update Bearer Request needs the APN-AMBR and at least one Bearer Context (Table 7.2.15-1)")
	}
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeUpdateBearerRequest,
		TEID:           teid,
		SequenceNumber: seq,
	}
	return Marshal(h, append(append([]*ie.IE(nil), bearerContexts...), apnAMBR))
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

// Delete Bearer Request EBI instances — TS 29.274 Rel-15 Table 7.2.9.2-1,
// IE Type / Ins. columns: "Linked EPS Bearer ID (LBI) | C | If the request
// corresponds to the bearer deactivation procedure in case all bearers
// belonging to a PDN connection shall be released ... | EBI | 0" and "EPS
// Bearer IDs | C | This IE shall be included ... for deleting bearers
// different from the default one, i.e. for dedicated bearers ... | EBI |
// 1". vectorcore-sgw's ParseDeleteBearerRequest reads exactly these
// (instance 0 → LBI, instance 1 → EBIs).
const (
	deleteBearerLBIInstance  uint8 = 0
	deleteBearerEBIsInstance uint8 = 1
)

// MarshalDeleteBearerRequest builds a Delete Bearer Request per TS 29.274
// Rel-15 Table 7.2.9.2-1 deleting dedicated bearers: ebis are the EPS
// Bearer IDs (instance 1; flat EBI IEs, NOT wrapped in a Bearer Context —
// verified against vectorcore-sgw's handleDeleteBearer). ebis must be
// non-empty. (Before audit M-2 these were sent at instance 0, which a
// receiver reads as the LBI — "all bearers belonging to a PDN connection
// shall be released" — so deleting a dedicated bearer released the whole
// PDN connection at the MME.)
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
		ies = append(ies, ie.NewEBIInstance(ebi, deleteBearerEBIsInstance))
	}
	return Marshal(h, ies)
}

// MarshalDeleteBearerRequestPDN builds a Delete Bearer Request releasing
// a whole PDN connection (Table 7.2.9.2-1: LBI, instance 0, "to indicate
// the default bearer associated with the PDN being disconnected"), with a
// Cause IE (instance 0) when cause is non-zero — e.g. for an access
// handover, where the Cause "shall be sent" (see
// ie.CauseRATChangedFrom3GPPToNon3GPP / CauseAccessChangedFromNon3GPPTo3GPP).
func MarshalDeleteBearerRequestPDN(teid uint32, seq uint32, lbi uint8, cause uint8) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        true,
		MessageType:    MsgTypeDeleteBearerRequest,
		TEID:           teid,
		SequenceNumber: seq,
	}
	ies := []*ie.IE{ie.NewEBIInstance(lbi, deleteBearerLBIInstance)}
	if cause != 0 {
		ies = append(ies, ie.NewCause(cause, 0, 0, 0, nil))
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
