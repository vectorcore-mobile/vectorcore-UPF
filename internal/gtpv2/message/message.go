// Package message implements the GTPv2-C message header and, for this
// phase (Stage A Phase 1 — GTPv2-C wire layer), the Echo Request/Response
// messages, per 3GPP TS 29.274 Rel-15 §5 (header) and §7.1 (path
// management messages). Session-lifecycle messages (Create/Modify/Delete
// Session) belong to the S5/S8-C session lifecycle phase.
package message

import (
	"encoding/binary"
	"fmt"
	"math"

	"vectorcore-upf/internal/gtpv2/ie"
)

// Message type codes per TS 29.274 Rel-15 Table 6.1-1 ("Message types for
// GTPv2"): "1 | Echo Request | | X |", "2 | Echo Response | | | X",
// "3 | Version Not Supported Indication | | | X".
const (
	MsgTypeEchoRequest         uint8 = 1
	MsgTypeEchoResponse        uint8 = 2
	MsgTypeVersionNotSupported uint8 = 3
	// Message type values per TS 29.274 Rel-15 Table 6.1-1, confirmed via
	// vectorcore-sgw/internal/gtpv2/message/message.go (see
	// docs/compliance/phase2-s5s8c-session-lifecycle.md).
	MsgTypeCreateSessionRequest  uint8 = 32
	MsgTypeCreateSessionResponse uint8 = 33
	MsgTypeModifyBearerRequest   uint8 = 34
	MsgTypeModifyBearerResponse  uint8 = 35
	MsgTypeDeleteSessionRequest  uint8 = 36
	MsgTypeDeleteSessionResponse uint8 = 37
	// Message type values per TS 29.274 Rel-15 Table 6.1-1 (Stage B Phase
	// 8), extracted from docs/specs/29274-f90.docx: "95 | Create Bearer
	// Request", "96 | Create Bearer Response", "97 | Update Bearer
	// Request", "98 | Update Bearer Response", "99 | Delete Bearer
	// Request", "100 | Delete Bearer Response" — confirmed against
	// vectorcore-sgw/internal/gtpv2/message/message.go (see
	// docs/compliance/phase8-dedicated-bearers-tft.md).
	MsgTypeCreateBearerRequest  uint8 = 95
	MsgTypeCreateBearerResponse uint8 = 96
	MsgTypeUpdateBearerRequest  uint8 = 97
	MsgTypeUpdateBearerResponse uint8 = 98
	MsgTypeDeleteBearerRequest  uint8 = 99
	MsgTypeDeleteBearerResponse uint8 = 100
)

// ResponseTypeFor returns the response message type for a given request
// type per TS 29.274 Table 6.1-1. Returns (0, false) for unknown/
// not-yet-implemented request types. Never compute response type
// arithmetically (C5) — use this function.
func ResponseTypeFor(reqType uint8) (uint8, bool) {
	switch reqType {
	case MsgTypeEchoRequest:
		return MsgTypeEchoResponse, true
	case MsgTypeCreateSessionRequest:
		return MsgTypeCreateSessionResponse, true
	case MsgTypeModifyBearerRequest:
		return MsgTypeModifyBearerResponse, true
	case MsgTypeDeleteSessionRequest:
		return MsgTypeDeleteSessionResponse, true
	case MsgTypeCreateBearerRequest:
		return MsgTypeCreateBearerResponse, true
	case MsgTypeUpdateBearerRequest:
		return MsgTypeUpdateBearerResponse, true
	case MsgTypeDeleteBearerRequest:
		return MsgTypeDeleteBearerResponse, true
	}
	return 0, false
}

// RequestTypeFor returns the request message type that produces a given
// response type — the inverse of ResponseTypeFor. Used by the transport
// layer to generically recognize response messages (rather than a single
// hardcoded message type as Phase 1's Echo-only transport did) and to key
// the inbound retransmit cache by the corresponding request type.
func RequestTypeFor(respType uint8) (uint8, bool) {
	switch respType {
	case MsgTypeEchoResponse:
		return MsgTypeEchoRequest, true
	case MsgTypeCreateSessionResponse:
		return MsgTypeCreateSessionRequest, true
	case MsgTypeModifyBearerResponse:
		return MsgTypeModifyBearerRequest, true
	case MsgTypeDeleteSessionResponse:
		return MsgTypeDeleteSessionRequest, true
	case MsgTypeCreateBearerResponse:
		return MsgTypeCreateBearerRequest, true
	case MsgTypeUpdateBearerResponse:
		return MsgTypeUpdateBearerRequest, true
	case MsgTypeDeleteBearerResponse:
		return MsgTypeDeleteBearerRequest, true
	}
	return 0, false
}

// Header is a parsed GTPv2-C message header.
//
// Per TS 29.274 Rel-15 §5.1 Figure 5.1-1 (general format, applies to both
// variants below): "Bits 6-8 represent the Version field. Bit 5
// represents the Piggybacking flag (P). Bit 4 represents the TEID flag
// (T). Bits 3-1 are spare" — i.e. in the base definition bit 3 of octet 1
// is plain spare, not a flag.
//
// Wire format when T=1 (TEID present) — per §5.4 ("EPC specific GTP-C
// header") and §5.5.1, which define bit 3 as MP (Message Priority) for
// this variant only:
//
//	Octet 1:    Version(3)=2 | P(1) | T(1)=1 | MP(1) | Spare(2)
//	Octet 2:    Message Type
//	Octet 3-4:  Message Length (total length of msg - 4)
//	Octet 5-8:  TEID
//	Octet 9-11: Sequence Number (big-endian, 3 bytes)
//	Octet 12:   MP=1 -> bits 8-5: Message Priority, bits 4-1: Spare; MP=0 -> Spare
//
// When T=0 (no TEID) — per §5.3 ("GTP-C header for Echo and Version Not
// Supported Indication messages"). §5.3's text does not define an MP
// subfield for this variant ("shall not contain the TEID field, but shall
// contain the Sequence Number fields, followed by one spare octet") — bit
// 3 of octet 1 remains plain spare per §5.1's base definition, and the
// trailing octet is plain spare with no Message-Priority subfield:
//
//	Octet 1:   Version(3)=2 | P(1) | T(1)=0 | Spare(3)
//	Octet 2:   Message Type
//	Octet 3-4: Message Length
//	Octet 5-7: Sequence Number
//	Octet 8:   Spare
type Header struct {
	Version         uint8
	PiggyBacked     bool
	HasTEID         bool
	MP              bool  // Message Priority flag. Only defined when HasTEID=true (§5.4/§5.5.1); always false when HasTEID=false (§5.3 has no MP bit).
	MessagePriority uint8 // 0-15 when MP=true; 0=highest priority (§5.5.1)
	MessageType     uint8
	Length          uint16
	TEID            uint32
	SequenceNumber  uint32
}

const (
	headerLenWithTEID    = 12
	headerLenWithoutTEID = 8
)

// ErrVersionNotSupported is returned by ParseHeader when the GTP version
// field is not 2. Per TS 29.274 Rel-15 §7.7.2, callers should send a
// Version Not Supported Indication.
type ErrVersionNotSupported struct {
	Version uint8
}

func (e *ErrVersionNotSupported) Error() string {
	return fmt.Sprintf("GTPv2-C unsupported version: %d", e.Version)
}

// ErrInvalidLength is returned by ParseHeader when the GTP declared length
// exceeds the received UDP payload. Hdr is the decoded header, populated
// so callers can apply TS 29.274 Rel-15 §7.7.3's per-message-type rule
// (see ValidateTFlag doc and the transport package's dispatch handling):
// Echo Request is explicitly exempted from the "send Invalid Length
// response" rule and must instead be silently discarded, per §7.7.3:
// "Apart from a piggybacked GTP message or an Echo Request message, if a
// GTP entity receives a Request message within an IP/UDP packet of a
// length that is inconsistent with the value specified in the Length
// field ... shall send the Response message with Cause IE value set to
// "Invalid Length"." Response messages (regardless of type) are always
// silently discarded on length mismatch per the same clause's next
// sentence.
type ErrInvalidLength struct {
	Hdr Header
}

func (e *ErrInvalidLength) Error() string {
	return fmt.Sprintf("GTPv2-C message truncated: declared %d octets, received fewer", 4+int(e.Hdr.Length))
}

// ValidateTFlag enforces the T-flag rule per TS 29.274 Rel-15 §5.3: "The
// GTPv2-C message header for the Echo Request, Echo Response and Version
// Not Supported Indication messages shall not contain the TEID field."
// All other EPC-specific messages use the §5.4 TEID-bearing header (T=1).
// This phase only defines Echo Request/Response/VNSI, so only the T=0
// branch is exercised by real traffic, but the check itself is generic
// (applies uniformly to any message type) so later phases get it for
// free.
func ValidateTFlag(h Header) error {
	switch h.MessageType {
	case MsgTypeEchoRequest, MsgTypeEchoResponse, MsgTypeVersionNotSupported:
		if h.HasTEID {
			return fmt.Errorf("GTPv2-C: message type %d must have T=0 (no TEID) per TS 29.274 Rel-15 §5.3", h.MessageType)
		}
	default:
		if !h.HasTEID {
			return fmt.Errorf("GTPv2-C: message type %d must have T=1 (TEID present) per TS 29.274 Rel-15 §5.4", h.MessageType)
		}
	}
	return nil
}

// ParseHeader decodes a GTPv2-C message header from b. Returns the header,
// the body bytes bounded by the declared Length field, and any error.
// Per TS 29.274 Rel-15 §5.1, Length = total_message_length - 4. IE parsing
// is bounded to the declared length; trailing data beyond it is not
// passed to the IE parser.
func ParseHeader(b []byte) (Header, []byte, error) {
	if len(b) < headerLenWithoutTEID {
		return Header{}, nil, fmt.Errorf("GTPv2-C header too short: %d bytes", len(b))
	}
	version := (b[0] >> 5) & 0x07
	if version != 2 {
		return Header{}, nil, &ErrVersionNotSupported{Version: version}
	}
	h := Header{
		Version:     version,
		PiggyBacked: b[0]&0x10 != 0,
		HasTEID:     b[0]&0x08 != 0,
		MessageType: b[1],
		Length:      binary.BigEndian.Uint16(b[2:4]),
	}
	// MP is only defined when HasTEID (§5.4/§5.5.1). For the no-TEID
	// variant (§5.3), bit 3 is plain spare per §5.1's base definition —
	// ignore it rather than misreading a spare bit as Message Priority.
	if h.HasTEID {
		h.MP = b[0]&0x04 != 0
	}

	minHeaderSize := headerLenWithoutTEID
	if h.HasTEID {
		minHeaderSize = headerLenWithTEID
	}
	if len(b) < minHeaderSize {
		return Header{}, nil, fmt.Errorf("GTPv2-C header (with TEID) too short: %d bytes", len(b))
	}

	if h.HasTEID {
		h.TEID = binary.BigEndian.Uint32(b[4:8])
		h.SequenceNumber = uint32(b[8])<<16 | uint32(b[9])<<8 | uint32(b[10])
		if h.MP {
			h.MessagePriority = b[11] >> 4
		}
	} else {
		h.SequenceNumber = uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
		// Octet 8 is plain Spare per §5.3 — no Message Priority subfield
		// in this header variant (h.MP is always false here).
	}

	declaredTotal := 4 + int(h.Length)
	if declaredTotal < minHeaderSize {
		return Header{}, nil, fmt.Errorf("GTPv2-C declared length %d too small for header", h.Length)
	}
	if declaredTotal > len(b) {
		return h, nil, &ErrInvalidLength{Hdr: h}
	}
	return h, b[minHeaderSize:declaredTotal], nil
}

// MarshalHeader encodes a GTPv2-C header. bodyLen is the byte length of
// the IEs that follow.
func MarshalHeader(h Header, bodyLen int) []byte {
	var buf []byte
	flags := uint8(0x40) // version=2, per §5.1: bits 6-8 = Version
	if h.PiggyBacked {
		flags |= 0x10
	}
	if h.HasTEID {
		flags |= 0x08
	}
	if h.MP && h.HasTEID {
		flags |= 0x04 // MP flag — only defined for the TEID-bearing header, §5.4/§5.5.1
	}
	if h.HasTEID {
		buf = make([]byte, headerLenWithTEID)
		buf[0] = flags
		buf[1] = h.MessageType
		binary.BigEndian.PutUint16(buf[2:4], uint16(headerLenWithTEID-4+bodyLen))
		binary.BigEndian.PutUint32(buf[4:8], h.TEID)
		buf[8] = byte(h.SequenceNumber >> 16)
		buf[9] = byte(h.SequenceNumber >> 8)
		buf[10] = byte(h.SequenceNumber)
		if h.MP {
			buf[11] = (h.MessagePriority & 0x0F) << 4
		}
	} else {
		buf = make([]byte, headerLenWithoutTEID)
		buf[0] = flags
		buf[1] = h.MessageType
		binary.BigEndian.PutUint16(buf[2:4], uint16(headerLenWithoutTEID-4+bodyLen))
		buf[4] = byte(h.SequenceNumber >> 16)
		buf[5] = byte(h.SequenceNumber >> 8)
		buf[6] = byte(h.SequenceNumber)
		// Octet 8 is plain Spare per §5.3 — no Message Priority subfield
		// exists for this header variant (h.MP is forced false above).
	}
	return buf
}

// Marshal encodes a complete GTPv2-C message (header + IEs) to wire format.
func Marshal(h Header, ies []*ie.IE) ([]byte, error) {
	var body []byte
	for _, i := range ies {
		if len(i.Value) > math.MaxUint16 {
			return nil, fmt.Errorf("GTPv2-C IE type %d instance %d length %d exceeds uint16", i.Type, i.Instance, len(i.Value))
		}
		body = append(body, i.Marshal()...)
	}
	headerBodyLen := len(body) + headerLenWithoutTEID - 4
	if h.HasTEID {
		headerBodyLen = len(body) + headerLenWithTEID - 4
	}
	if headerBodyLen > math.MaxUint16 {
		return nil, fmt.Errorf("GTPv2-C message type %d length %d exceeds uint16", h.MessageType, headerBodyLen)
	}
	hdr := MarshalHeader(h, len(body))
	return append(hdr, body...), nil
}

// Parse decodes a complete GTPv2-C message from wire bytes. Returns the
// header, decoded IEs, and any error.
func Parse(b []byte) (Header, []*ie.IE, error) {
	h, body, err := ParseHeader(b)
	if err != nil {
		return Header{}, nil, err
	}
	ies, err := ie.ParseIEs(body)
	if err != nil {
		return Header{}, nil, fmt.Errorf("GTPv2-C IE parse: %w", err)
	}
	return h, ies, nil
}
