// Package ie implements the GTPv2-C Information Element TLIV framework and
// the Recovery IE, per 3GPP TS 29.274 Rel-15 §8.2.1 (general format) and
// §8.5 (Recovery). This phase (Stage A Phase 1 — GTPv2-C wire layer) only
// needs Recovery; session-lifecycle IEs (IMSI, F-TEID, APN, PAA, Bearer
// Context, ...) belong to the S5/S8-C session lifecycle phase.
package ie

import (
	"encoding/binary"
	"fmt"
)

// IE type values per TS 29.274 Rel-15 §8.1 (clause 8.1 defines the valid
// IE Type values referenced from §8.2.1's general format description).
const (
	// TypeRecovery = 3 per TS 29.274 Rel-15 Figure 8.5-1 (§8.5, "Recovery
	// (Restart Counter)"): "Octet 1 Type = 3 (decimal)".
	TypeRecovery uint8 = 3
)

// IE is a GTPv2-C Information Element per TS 29.274 Rel-15 §8.2.1.
//
// Wire format (TLIV — Type, Length, Instance, Value), per §8.2.1 and the
// octet layout in Figure 8.5-1 (representative of every non-extended IE):
//
//	Octet 1:   Type
//	Octet 2-3: Length (value length "n", not including Type/Length/octet-4; big-endian)
//	Octet 4:   Spare(4, high nibble) | Instance(4, low nibble)
//	Octet 5+:  Value (Length octets)
//
// §8.2.1: "An IE has the following mandatory fields: - Type field... -
// Length: This field contains the length of the information element
// excluding the first four octets... - Instance: This field shall be used
// to differentiate amongst different parameters..."
type IE struct {
	Type     uint8
	Instance uint8
	Value    []byte
}

// Marshal encodes the IE to wire format per §8.2.1.
func (i *IE) Marshal() []byte {
	buf := make([]byte, 4+len(i.Value))
	buf[0] = i.Type
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(i.Value)))
	buf[3] = i.Instance & 0x0F
	copy(buf[4:], i.Value)
	return buf
}

// ParseIEs decodes a sequence of IEs from b. b must be exactly the IE
// region of a message body (already bounded by the header's declared
// Length field by the caller — see message.ParseHeader).
// InvalidLengthError is an IE whose Length field runs past the end of the
// message — TS 29.274 §7.7.7: detectable "If the Length value in the IE
// header is greater than the overall length of the message", answered with
// "Invalid length" and "the type and instance of the offending IE" (audit
// M-5).
type InvalidLengthError struct {
	Type, Instance uint8
	Length         uint16
	Have           int
}

func (e *InvalidLengthError) Error() string {
	return fmt.Sprintf("GTPv2-C IE type %d instance %d value truncated: need %d, have %d", e.Type, e.Instance, e.Length, e.Have)
}

func ParseIEs(b []byte) ([]*IE, error) {
	var ies []*IE
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("GTPv2-C IE header truncated: %d bytes remain", len(b))
		}
		typ := b[0]
		length := binary.BigEndian.Uint16(b[1:3])
		instance := b[3] & 0x0F
		b = b[4:]
		if int(length) > len(b) {
			return nil, &InvalidLengthError{Type: typ, Instance: instance, Length: length, Have: len(b)}
		}
		val := make([]byte, length)
		copy(val, b[:length])
		ies = append(ies, &IE{Type: typ, Instance: instance, Value: val})
		b = b[length:]
	}
	return ies, nil
}

// FindFirst returns the first IE with the given type and instance 0, or nil.
func FindFirst(ies []*IE, typ uint8) *IE {
	return FindInstance(ies, typ, 0)
}

// FindInstance returns the first IE with the given type and instance, or nil.
func FindInstance(ies []*IE, typ, instance uint8) *IE {
	for _, i := range ies {
		if i.Type == typ && i.Instance == instance {
			return i
		}
	}
	return nil
}

// NewRecovery creates a Recovery IE per TS 29.274 Rel-15 §8.5 Figure 8.5-1:
// "The Recovery (Restart Counter) is encoded as 1 octet."
func NewRecovery(restartCounter uint8) *IE {
	return &IE{Type: TypeRecovery, Value: []byte{restartCounter}}
}

// RecoveryValue returns the restart counter from a Recovery IE.
func (i *IE) RecoveryValue() (uint8, error) {
	if i.Type != TypeRecovery {
		return 0, fmt.Errorf("IE type %d is not Recovery", i.Type)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Recovery IE too short")
	}
	return i.Value[0], nil
}
