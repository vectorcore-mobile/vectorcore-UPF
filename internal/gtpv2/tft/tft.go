// Package tft implements a minimal encoder/decoder for the EPS Bearer
// Level Traffic Flow Template content carried inside the GTPv2-C Bearer
// TFT IE (TS 29.274 Rel-15 §8.19, IE Type=84 — see internal/gtpv2/ie).
// TS 29.274 §8.19 points to TS 24.008 §10.5.6.12 for the TFT's own byte
// encoding, extracted via `antiword docs/specs/24008-f90.doc` (this
// section extracts cleanly, unlike the PCO/QCI tables documented
// elsewhere in this project — no strings(1) fallback needed here).
//
// Stage B Phase 8 scope cut (see docs/compliance/phase8-dedicated-bearers-tft.md):
// this package only builds/parses a single-packet-filter "create new TFT"
// (TS 24.008 Table 10.5.162 operation code 001), with at most two packet
// filter components — Protocol identifier/Next header type (0x30) and
// Single remote port type (0x50). This is deliberately not a general
// packet-classification engine (multi-filter TFTs, IPv4/IPv6 address
// components, port ranges, "add/replace/delete" operations, and the
// Parameters list are all out of scope) — enough to drive one
// static-policy-configured dedicated bearer's classification, per this
// phase's stated scope.
package tft

import "fmt"

// TFT operation codes per TS 24.008 Rel-15 Table 10.5.162, octet 3 bits 8-6.
const (
	OpCreateNewTFT uint8 = 0x01 // "0 0 1 Create new TFT"
)

// Packet filter direction per TS 24.008 Rel-15 §10.5.6.12, packet filter
// identifier/direction octet, bits 6-5.
const (
	DirectionPreRel7     uint8 = 0x00 // "00 - pre Rel-7 TFT filter"
	DirectionDownlink    uint8 = 0x01 // "01 - downlink only"
	DirectionUplink      uint8 = 0x02 // "10 - uplink only"
	DirectionBidirection uint8 = 0x03 // "11 - bidirectional"
)

// Packet filter component type identifiers per TS 24.008 Rel-15
// §10.5.6.12 (component type table, bits 8-1 of the first octet of a
// packet filter component):
const (
	// componentProtocolIdentifier = "0 0 1 1 0 0 0 0 Protocol
	// identifier/Next header type" = 0x30. Value field: 1 octet (protocol
	// number, e.g. IPPROTO_UDP=17/IPPROTO_TCP=6).
	componentProtocolIdentifier uint8 = 0x30
	// componentSingleRemotePort = "0 1 0 1 0 0 0 0 Single remote port
	// type" = 0x50. Value field: 2 octets, the port number.
	componentSingleRemotePort uint8 = 0x50
)

// Filter is one packet filter this package can build/parse — a subset of
// TS 24.008's packet filter component set, per this package's doc comment.
type Filter struct {
	Direction  uint8 // one of the Direction* constants
	Precedence uint8 // "packet filter evaluation precedence" — lower value = higher precedence

	HasProtocol bool
	Protocol    uint8 // IP protocol number (e.g. 17=UDP, 6=TCP)

	HasRemotePort bool
	RemotePort    uint16
}

// Marshal builds a "create new TFT" TFT IE value containing exactly one
// packet filter (identifier=1), per TS 24.008 Rel-15 Figure 10.5.144/
// Figure 10.5.144b and Table 10.5.162. Returns an error if f specifies no
// component (an empty packet filter is not meaningful).
func Marshal(f Filter) ([]byte, error) {
	if !f.HasProtocol && !f.HasRemotePort {
		return nil, fmt.Errorf("tft: filter has no components")
	}
	var contents []byte
	if f.HasProtocol {
		contents = append(contents, componentProtocolIdentifier, f.Protocol)
	}
	if f.HasRemotePort {
		contents = append(contents, componentSingleRemotePort, byte(f.RemotePort>>8), byte(f.RemotePort))
	}
	if len(contents) > 0xFF {
		return nil, fmt.Errorf("tft: packet filter contents too long: %d bytes", len(contents))
	}

	// Octet 3: TFT operation code (bits 8-6) | E bit (bit 5, 0=no
	// parameters list) | Number of packet filters (bits 4-1) = 1.
	octet3 := (OpCreateNewTFT << 5) | 0x01

	// Packet filter identifier/direction octet: bits 8-7 spare(0), bits
	// 6-5 = direction, bits 4-1 = identifier (1).
	filterHdr := (f.Direction << 5) | 0x01

	v := []byte{octet3, filterHdr, f.Precedence, byte(len(contents))}
	v = append(v, contents...)
	return v, nil
}

// Parse decodes a single-packet-filter "create new TFT" value built by
// Marshal. Rejects (rather than silently ignores) any operation code,
// filter count, or component type outside this package's supported subset
// — this is a fuzz-tested parser over untrusted network input (C20), so
// every rejection path must be a controlled error, never a panic or an
// out-of-bounds read.
func Parse(v []byte) (Filter, error) {
	if len(v) < 4 {
		return Filter{}, fmt.Errorf("tft: value too short: %d bytes (need >= 4)", len(v))
	}
	opCode := v[0] >> 5
	eBit := v[0] & 0x10
	numFilters := v[0] & 0x0F
	if opCode != OpCreateNewTFT {
		return Filter{}, fmt.Errorf("tft: unsupported TFT operation code %d (only 'create new TFT'=1 supported)", opCode)
	}
	if eBit != 0 {
		return Filter{}, fmt.Errorf("tft: parameters list (E bit set) not supported")
	}
	if numFilters != 1 {
		return Filter{}, fmt.Errorf("tft: unsupported packet filter count %d (only 1 supported)", numFilters)
	}

	direction := (v[1] >> 5) & 0x03
	precedence := v[2]
	contentsLen := int(v[3])
	contents := v[4:]
	if len(contents) < contentsLen {
		return Filter{}, fmt.Errorf("tft: packet filter contents truncated: declared %d, have %d", contentsLen, len(contents))
	}
	contents = contents[:contentsLen]

	f := Filter{Direction: direction, Precedence: precedence}
	for len(contents) > 0 {
		compType := contents[0]
		contents = contents[1:]
		switch compType {
		case componentProtocolIdentifier:
			if len(contents) < 1 {
				return Filter{}, fmt.Errorf("tft: Protocol identifier component truncated")
			}
			f.HasProtocol = true
			f.Protocol = contents[0]
			contents = contents[1:]
		case componentSingleRemotePort:
			if len(contents) < 2 {
				return Filter{}, fmt.Errorf("tft: Single remote port component truncated")
			}
			f.HasRemotePort = true
			f.RemotePort = uint16(contents[0])<<8 | uint16(contents[1])
			contents = contents[2:]
		default:
			return Filter{}, fmt.Errorf("tft: unsupported packet filter component type 0x%02X", compType)
		}
	}
	if !f.HasProtocol && !f.HasRemotePort {
		return Filter{}, fmt.Errorf("tft: packet filter has no recognized components")
	}
	return f, nil
}
