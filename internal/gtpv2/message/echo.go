package message

import "vectorcore-upf/internal/gtpv2/ie"

// EchoRequest is a GTPv2-C Echo Request per TS 29.274 Rel-15 §7.1.1.
type EchoRequest struct {
	Header   Header
	Recovery *ie.IE
}

// EchoResponse is a GTPv2-C Echo Response per TS 29.274 Rel-15 §7.1.2.
type EchoResponse struct {
	Header   Header
	Recovery *ie.IE
}

// ParseEchoRequest decodes an Echo Request. Recovery is M per Table
// 7.1.1-1 ("Recovery | M | | Recovery | 0"), but §7.7.6 explicitly
// exempts Echo Request from the "Mandatory IE missing" rejection rule
// ("Apart from Echo Request message, if one or more mandatory
// information elements are missing... shall send a Response message with
// Cause IE value set to Mandatory IE missing"), so this parser does not
// reject a request with Recovery absent — it returns nil for Recovery in
// that case rather than erroring. See docs/compliance/
// phase1-gtpv2c-wire-layer.md for the SGW-interop reason this matters:
// vectorcore-sgw's s5c client omits Recovery from repeat Echo Requests
// once a peer has already seen its current restart counter.
func ParseEchoRequest(h Header, ies []*ie.IE) *EchoRequest {
	return &EchoRequest{Header: h, Recovery: ie.FindFirst(ies, ie.TypeRecovery)}
}

// ParseEchoResponse decodes an Echo Response.
func ParseEchoResponse(h Header, ies []*ie.IE) *EchoResponse {
	return &EchoResponse{Header: h, Recovery: ie.FindFirst(ies, ie.TypeRecovery)}
}

// MarshalEchoRequest encodes an Echo Request with the given sequence
// number. restartCounter is nil-able: per Table 7.1.1-1 Recovery is M
// when sending, but this transport-level helper is also used to build
// requests before a restart counter is known (e.g. very early in a
// procedure) — callers in this phase always pass a non-nil counter for
// outbound-initiated Echo (see internal/smf/recovery); nil is accepted so
// the header-construction path stays symmetric with MarshalEchoResponse's
// own construction logic and does not silently fabricate a bogus counter
// value.
func MarshalEchoRequest(seq uint32, restartCounter *uint8) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        false,
		MessageType:    MsgTypeEchoRequest,
		SequenceNumber: seq,
	}
	var ies []*ie.IE
	if restartCounter != nil {
		ies = append(ies, ie.NewRecovery(*restartCounter))
	}
	return Marshal(h, ies)
}

// MarshalEchoResponse encodes an Echo Response for the given request.
// Recovery is M per Table 7.1.2-1 and is always included here — the
// §7.7.6 carve-out applies only to received Echo Request, not to what
// this node sends.
func MarshalEchoResponse(req *EchoRequest, restartCounter uint8) ([]byte, error) {
	h := Header{
		Version:        2,
		HasTEID:        false,
		MessageType:    MsgTypeEchoResponse,
		SequenceNumber: req.Header.SequenceNumber,
	}
	ies := []*ie.IE{ie.NewRecovery(restartCounter)}
	return Marshal(h, ies)
}
