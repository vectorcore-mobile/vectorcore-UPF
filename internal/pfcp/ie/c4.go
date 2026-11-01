package ie

import (
	"encoding/binary"
	"fmt"
)

// Audit C-4 (OCS Final-Unit-Indication): Redirect Information and the PDI
// optimization (Traffic Endpoint) IEs. Constants and quoted extracts are
// in docs/compliance/c4-final-unit-indication.md, Step 1.
const (
	TypeRedirectInformation    uint16 = 38  // Table 8.1.2-1: "38 | Redirect Information | Extendable /Clause 8.2.20 | (8+a-1)-4"
	TypeCreateTrafficEndpoint  uint16 = 127 // "127 | Create Traffic Endpoint | Extendable / Table 7.5.2.7"
	TypeCreatedTrafficEndpoint uint16 = 128 // "128 | Created Traffic Endpoint | Extendable / Table 7.5.3.5"
	TypeRemoveTrafficEndpoint  uint16 = 130 // "130 | Remove Traffic Endpoint | Extendable / Table 7.5.4.14"
	TypeTrafficEndpointID      uint16 = 131 // "131 | Traffic Endpoint ID | Extendable / Clause 8.2.92 | 1"
)

// Redirect Address Type values, TS 29.244 Rel-15 Table 8.2.20-1. Values
// 0-3 equal RFC 4006 §8.38's Redirect-Address-Type values, as §8.2.20
// requires ("as specified in clauses 8.38 and 8.39 of IETF RFC 4006").
const (
	RedirectAddressIPv4        uint8 = 0 // "IPv4 address | 0"
	RedirectAddressIPv6        uint8 = 1 // "IPv6 address | 1"
	RedirectAddressURL         uint8 = 2 // "URL | 2"
	RedirectAddressSIPURI      uint8 = 3 // "SIP URI | 3"
	RedirectAddressIPv4AndIPv6 uint8 = 4 // "IPv4 and IPv6 addresses | 4"
)

// RedirectInformation is a decoded Redirect Information IE (§8.2.20).
// OtherAddress is set only for RedirectAddressIPv4AndIPv6: "the Redirect
// Information IE shall include an IPv4 address and an IPv6 address in
// the Redirect Server Address IE and Other Redirect Server Address."
type RedirectInformation struct {
	AddressType  uint8
	Address      string
	OtherAddress string
}

// NewRedirectInformation builds a Redirect Information IE per Figure
// 8.2.20-1: octet 5 "Spare | Spare | Spare | Spare | Redirect Address
// Type" (bits 4-1), octets 6-7 "Redirect Server Address Length=a", the
// address, then for type 4 "Other Redirect Server Address Length=b" and
// the other address.
func NewRedirectInformation(r RedirectInformation) *IE {
	v := []byte{r.AddressType & 0x0F}
	v = binary.BigEndian.AppendUint16(v, uint16(len(r.Address)))
	v = append(v, r.Address...)
	if r.AddressType == RedirectAddressIPv4AndIPv6 {
		v = binary.BigEndian.AppendUint16(v, uint16(len(r.OtherAddress)))
		v = append(v, r.OtherAddress...)
	}
	return &IE{Type: TypeRedirectInformation, Value: v}
}

// RedirectInformationValue decodes a Redirect Information IE. Untrusted
// wire input (C20): every length is checked.
func (i *IE) RedirectInformationValue() (RedirectInformation, error) {
	var r RedirectInformation
	if i.Type != TypeRedirectInformation {
		return r, fmt.Errorf("IE type %d is not Redirect Information (%d)", i.Type, TypeRedirectInformation)
	}
	v := i.Value
	if len(v) < 3 {
		return r, fmt.Errorf("Redirect Information too short: %d octets", len(v))
	}
	r.AddressType = v[0] & 0x0F // bits 8-5 are spare
	if r.AddressType > RedirectAddressIPv4AndIPv6 {
		return r, fmt.Errorf("Redirect Information: Redirect Address Type %d is spare (Table 8.2.20-1)", r.AddressType)
	}
	n := int(binary.BigEndian.Uint16(v[1:3]))
	v = v[3:]
	if len(v) < n {
		return r, fmt.Errorf("Redirect Information: Redirect Server Address truncated: declared %d, have %d", n, len(v))
	}
	r.Address, v = string(v[:n]), v[n:]
	if r.AddressType == RedirectAddressIPv4AndIPv6 {
		if len(v) < 2 {
			return r, fmt.Errorf("Redirect Information: type 4 without Other Redirect Server Address")
		}
		m := int(binary.BigEndian.Uint16(v[0:2]))
		v = v[2:]
		if len(v) < m {
			return r, fmt.Errorf("Redirect Information: Other Redirect Server Address truncated: declared %d, have %d", m, len(v))
		}
		r.OtherAddress = string(v[:m])
	}
	return r, nil
}

// NewTrafficEndpointID builds a Traffic Endpoint ID IE per Figure
// 8.2.92-1: "5 | Traffic Endpoint ID value".
func NewTrafficEndpointID(id uint8) *IE {
	return &IE{Type: TypeTrafficEndpointID, Value: []byte{id}}
}

// TrafficEndpointIDValue decodes a Traffic Endpoint ID IE.
func (i *IE) TrafficEndpointIDValue() (uint8, error) {
	if i.Type != TypeTrafficEndpointID {
		return 0, fmt.Errorf("IE type %d is not Traffic Endpoint ID (%d)", i.Type, TypeTrafficEndpointID)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Traffic Endpoint ID IE too short")
	}
	return i.Value[0], nil
}

// NewCreateTrafficEndpoint builds a Create Traffic Endpoint grouped IE
// (Table 7.5.2.7-1): "Traffic Endpoint ID | M", "Local F-TEID | O", "UE IP
// address | O".
func NewCreateTrafficEndpoint(children ...*IE) *IE {
	return newGrouped(TypeCreateTrafficEndpoint, children...)
}

// NewCreatedTrafficEndpoint builds a Created Traffic Endpoint grouped IE
// (Table 7.5.3.5-1): "Traffic Endpoint ID | M", "Local F-TEID | C | If the
// UP function allocates the F-TEID, this IE shall be present".
func NewCreatedTrafficEndpoint(children ...*IE) *IE {
	return newGrouped(TypeCreatedTrafficEndpoint, children...)
}

// NewRemoveTrafficEndpoint builds a Remove Traffic Endpoint grouped IE
// (Table 7.5.4.14-1): "Traffic Endpoint ID | M".
func NewRemoveTrafficEndpoint(children ...*IE) *IE {
	return newGrouped(TypeRemoveTrafficEndpoint, children...)
}
