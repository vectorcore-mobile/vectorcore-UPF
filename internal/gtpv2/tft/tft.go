// Package tft encodes and decodes the EPS Bearer Level Traffic Flow
// Template carried inside the GTPv2-C Bearer TFT IE (TS 29.274 Rel-15
// §8.19, IE Type=84 — see internal/gtpv2/ie). TS 29.274 §8.19 points to TS
// 24.008 §10.5.6.12 for the TFT's own byte encoding, extracted via
// `antiword docs/specs/24008-f90.doc`.
//
// Audit M-15 (full bearer binding,
// docs/compliance/m3-m15-apn-ambr-bearer-binding.md) widened this package
// from Stage B Phase 8's single-filter "create new TFT" to what the SMF's
// PDN GW role sends: the "create new TFT", "add packet filters to existing
// TFT" and "delete packet filters from existing TFT" operations, up to 15
// packet filters, and the address/port/protocol components a Gx
// Flow-Description can express. The parameters list (E bit) and the SPI,
// Type of service, Flow label and local-address components are not
// produced and are rejected on parse.
package tft

import (
	"fmt"
	"net/netip"
)

// TFT operation codes per TS 24.008 Rel-15 Table 10.5.162, octet 3 bits 8-6.
const (
	OpCreateNewTFT      uint8 = 0x01 // "0 0 1 Create new TFT"
	OpAddFilters        uint8 = 0x03 // "0 1 1 Add packet filters to existing TFT"
	OpDeleteFilters     uint8 = 0x05 // "1 0 1 Delete packet filters from existing TFT"
	opDeleteExisting    uint8 = 0x02 // "0 1 0 Delete existing TFT" (parse only)
	opReplaceFilters    uint8 = 0x04 // "1 0 0 Replace packet filters in existing TFT" (parse only)
	opIgnore, opNoTFTOp uint8 = 0x00, 0x06
)

// MaxFilters is Table 10.5.162's bound: "For all other operations, the
// number of packet filters shall be greater than 0 and less than or equal
// to 15."
const MaxFilters = 15

// Packet filter direction per TS 24.008 Rel-15 §10.5.6.12, packet filter
// identifier/direction octet, bits 6-5.
const (
	DirectionPreRel7     uint8 = 0x00 // "00 - pre Rel-7 TFT filter"
	DirectionDownlink    uint8 = 0x01 // "01 - downlink only"
	DirectionUplink      uint8 = 0x02 // "10 - uplink only"
	DirectionBidirection uint8 = 0x03 // "11 - bidirectional"
)

// Packet filter component type identifiers per TS 24.008 Rel-15 Table
// 10.5.162 ("Packet filter component type identifier", bits 8-1).
const (
	// "0 0 0 1 0 0 0 0 IPv4 remote address type": "a four octet IPv4
	// address field and a four octet IPv4 address mask field".
	componentIPv4RemoteAddress uint8 = 0x10
	// "0 0 1 0 0 0 0 0 IPv6 remote address type": "a sixteen octet IPv6
	// address field and a sixteen octet IPv6 address mask field". The
	// /prefix-length form (0x21) "shall be used, instead of IPv6 remote
	// address type, when both the MS and network indication for support
	// of the Local address in TFT are present" — not negotiated here.
	componentIPv6RemoteAddress uint8 = 0x20
	// "0 0 1 1 0 0 0 0 Protocol identifier/Next header type": "one octet".
	componentProtocolIdentifier uint8 = 0x30
	// "0 1 0 0 0 0 0 0 Single local port type": "two octet".
	componentSingleLocalPort uint8 = 0x40
	// "0 1 0 0 0 0 0 1 Local port range type": "a two octet port range low
	// limit field and a two octet port range high limit field".
	componentLocalPortRange uint8 = 0x41
	// "0 1 0 1 0 0 0 0 Single remote port type".
	componentSingleRemotePort uint8 = 0x50
	// "0 1 0 1 0 0 0 1 Remote port range type".
	componentRemotePortRange uint8 = 0x51
)

// Filter is one packet filter. "The term local refers to the MS and the
// term remote refers to an external network entity." A zero port range
// (Lo=Hi=0) means any port; Lo=Hi a single port.
type Filter struct {
	// ID is the packet filter identifier (1-15), "used to identify each
	// packet filter in a TFT. The least significant 4 bits are used." 0 in
	// Marshal's single-filter form means 1.
	ID         uint8
	Direction  uint8 // one of the Direction* constants
	Precedence uint8 // "Higher the value ... lower the precedence"

	HasProtocol bool
	Protocol    uint8 // IP protocol number (e.g. 17=UDP, 6=TCP)

	// Remote is the remote address and mask; invalid = any.
	Remote netip.Prefix

	RemotePortLo, RemotePortHi uint16
	LocalPortLo, LocalPortHi   uint16

	// HasRemotePort/RemotePort is Stage B Phase 8's single-remote-port
	// form, kept for its callers: equivalent to RemotePortLo=Hi=RemotePort.
	HasRemotePort bool
	RemotePort    uint16
}

func (f Filter) remotePorts() (lo, hi uint16) {
	if f.HasRemotePort && f.RemotePortLo == 0 && f.RemotePortHi == 0 {
		return f.RemotePort, f.RemotePort
	}
	return f.RemotePortLo, f.RemotePortHi
}

// TFT is a decoded Traffic Flow Template.
type TFT struct {
	Op      uint8
	Filters []Filter // create/add
	IDs     []uint8  // delete packet filters
}

// Marshal builds a "create new TFT" value containing f alone (identifier
// f.ID, or 1) — Stage B Phase 8's form.
func Marshal(f Filter) ([]byte, error) {
	if f.ID == 0 {
		f.ID = 1
	}
	return Encode(OpCreateNewTFT, []Filter{f})
}

// Encode builds a "create new TFT" or "add packet filters to existing TFT"
// value (TS 24.008 Figure 10.5.144 octet 3, then Figure 10.5.144b's packet
// filter list).
func Encode(op uint8, filters []Filter) ([]byte, error) {
	if op != OpCreateNewTFT && op != OpAddFilters {
		return nil, fmt.Errorf("tft: Encode supports create/add, not operation %d", op)
	}
	if len(filters) == 0 || len(filters) > MaxFilters {
		return nil, fmt.Errorf("tft: %d packet filters (need 1-%d)", len(filters), MaxFilters)
	}
	v := []byte{op<<5 | uint8(len(filters))} // E bit 0: no parameters list
	seen := map[uint8]bool{}
	for _, f := range filters {
		if f.ID == 0 || f.ID > 15 || seen[f.ID] {
			return nil, fmt.Errorf("tft: packet filter identifier %d missing, out of range or repeated", f.ID)
		}
		seen[f.ID] = true
		contents, err := components(f)
		if err != nil {
			return nil, err
		}
		// Figure 10.5.144b octet 4: bits 8-7 spare, bits 6-5 "Packet
		// filter direction", bits 4-1 "Packet filter identifier".
		v = append(v, (f.Direction&0x03)<<4|f.ID&0x0F, f.Precedence, byte(len(contents)))
		v = append(v, contents...)
	}
	return v, nil
}

// EncodeDelete builds a "delete packet filters from existing TFT" value:
// Figure 10.5.144a's list of packet filter identifiers.
func EncodeDelete(ids []uint8) ([]byte, error) {
	if len(ids) == 0 || len(ids) > MaxFilters {
		return nil, fmt.Errorf("tft: %d packet filter identifiers (need 1-%d)", len(ids), MaxFilters)
	}
	v := []byte{OpDeleteFilters<<5 | uint8(len(ids))}
	for _, id := range ids {
		if id == 0 || id > 15 {
			return nil, fmt.Errorf("tft: packet filter identifier %d out of range", id)
		}
		v = append(v, id&0x0F)
	}
	return v, nil
}

// components encodes f's packet filter contents.
func components(f Filter) ([]byte, error) {
	var c []byte
	if f.Remote.IsValid() {
		a := f.Remote.Addr()
		if a.Is4() {
			b := a.As4()
			m := prefixMask(f.Remote.Bits(), 32)
			c = append(c, componentIPv4RemoteAddress)
			c = append(c, b[:]...)
			c = append(c, m...)
		} else {
			b := a.As16()
			m := prefixMask(f.Remote.Bits(), 128)
			c = append(c, componentIPv6RemoteAddress)
			c = append(c, b[:]...)
			c = append(c, m...)
		}
	}
	if f.HasProtocol {
		c = append(c, componentProtocolIdentifier, f.Protocol)
	}
	c = appendPorts(c, f.LocalPortLo, f.LocalPortHi, componentSingleLocalPort, componentLocalPortRange)
	rlo, rhi := f.remotePorts()
	c = appendPorts(c, rlo, rhi, componentSingleRemotePort, componentRemotePortRange)
	if len(c) == 0 {
		return nil, fmt.Errorf("tft: packet filter %d has no components", f.ID)
	}
	if len(c) > 0xFF {
		return nil, fmt.Errorf("tft: packet filter contents too long: %d bytes", len(c))
	}
	return c, nil
}

func appendPorts(c []byte, lo, hi uint16, single, rng uint8) []byte {
	switch {
	case lo == 0 && hi == 0:
		return c
	case hi == 0 || hi == lo:
		return append(c, single, byte(lo>>8), byte(lo))
	default:
		return append(c, rng, byte(lo>>8), byte(lo), byte(hi>>8), byte(hi))
	}
}

func prefixMask(bits, total int) []byte {
	m := make([]byte, total/8)
	for i := 0; i < bits && i < total; i++ {
		m[i/8] |= 0x80 >> (i % 8)
	}
	return m
}

// maskBits returns the prefix length of a contiguous mask, or -1.
func maskBits(m []byte) int {
	n, zero := 0, false
	for _, b := range m {
		for bit := 7; bit >= 0; bit-- {
			set := b&(1<<bit) != 0
			switch {
			case set && zero:
				return -1
			case set:
				n++
			default:
				zero = true
			}
		}
	}
	return n
}

// Parse decodes a single-packet-filter "create new TFT" value — Stage
// B Phase 8's Parse, kept for its callers.
func Parse(v []byte) (Filter, error) {
	t, err := Decode(v)
	if err != nil {
		return Filter{}, err
	}
	if t.Op != OpCreateNewTFT || len(t.Filters) != 1 {
		return Filter{}, fmt.Errorf("tft: want a single-filter 'create new TFT', got operation %d with %d filters", t.Op, len(t.Filters))
	}
	return t.Filters[0], nil
}

// Decode parses a TFT value. A parameters list, a component type this
// package does not produce, a repeated component (Table 10.5.162: "there
// shall not be more than one occurrence of each packet filter component
// type") or a non-contiguous address mask is rejected. This is a
// fuzz-tested parser over untrusted network input (C20): every rejection
// is a controlled error, never a panic or an out-of-bounds read.
func Decode(v []byte) (TFT, error) {
	if len(v) < 1 {
		return TFT{}, fmt.Errorf("tft: empty value")
	}
	op := v[0] >> 5
	n := int(v[0] & 0x0F)
	if v[0]&0x10 != 0 {
		return TFT{}, fmt.Errorf("tft: parameters list (E bit set) not supported")
	}
	t := TFT{Op: op}
	rest := v[1:]
	switch op {
	case opDeleteExisting, opIgnore, opNoTFTOp:
		if n != 0 || len(rest) != 0 {
			return TFT{}, fmt.Errorf("tft: operation %d with %d packet filters and %d octets (must be empty)", op, n, len(rest))
		}
		return t, nil
	case OpDeleteFilters:
		if n == 0 || len(rest) < n {
			return TFT{}, fmt.Errorf("tft: delete of %d packet filters, %d octets", n, len(rest))
		}
		if len(rest) != n {
			return TFT{}, fmt.Errorf("tft: %d octets after the packet filter identifiers", len(rest)-n)
		}
		for _, b := range rest {
			t.IDs = append(t.IDs, b&0x0F)
		}
		return t, nil
	case OpCreateNewTFT, OpAddFilters, opReplaceFilters:
	default:
		return TFT{}, fmt.Errorf("tft: reserved TFT operation code %d", op)
	}
	if n == 0 {
		return TFT{}, fmt.Errorf("tft: operation %d with no packet filters", op)
	}
	for i := 0; i < n; i++ {
		if len(rest) < 3 {
			return TFT{}, fmt.Errorf("tft: packet filter %d truncated", i+1)
		}
		f := Filter{ID: rest[0] & 0x0F, Direction: (rest[0] >> 4) & 0x03, Precedence: rest[1]}
		clen := int(rest[2])
		rest = rest[3:]
		if len(rest) < clen {
			return TFT{}, fmt.Errorf("tft: packet filter contents truncated: declared %d, have %d", clen, len(rest))
		}
		if err := decodeComponents(rest[:clen], &f); err != nil {
			return TFT{}, err
		}
		rest = rest[clen:]
		t.Filters = append(t.Filters, f)
	}
	if len(rest) != 0 {
		// E bit 0: "parameters list is not included", so nothing follows
		// the packet filter list.
		return TFT{}, fmt.Errorf("tft: %d octets after the packet filter list", len(rest))
	}
	return t, nil
}

func decodeComponents(c []byte, f *Filter) error {
	seen := map[uint8]bool{}
	for len(c) > 0 {
		typ := c[0]
		c = c[1:]
		if seen[typ] {
			return fmt.Errorf("tft: packet filter component 0x%02X repeated", typ)
		}
		seen[typ] = true
		need := map[uint8]int{
			componentIPv4RemoteAddress: 8, componentIPv6RemoteAddress: 32, componentProtocolIdentifier: 1,
			componentSingleLocalPort: 2, componentLocalPortRange: 4, componentSingleRemotePort: 2, componentRemotePortRange: 4,
		}[typ]
		if need == 0 {
			return fmt.Errorf("tft: unsupported packet filter component type 0x%02X", typ)
		}
		if len(c) < need {
			return fmt.Errorf("tft: packet filter component 0x%02X truncated", typ)
		}
		val := c[:need]
		c = c[need:]
		u16 := func(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
		// Port 0 (or the range 0-0) matches nothing real and is this
		// model's "any port", so it cannot be represented: rejected.
		if (typ == componentSingleLocalPort || typ == componentSingleRemotePort) && u16(val) == 0 ||
			(typ == componentLocalPortRange || typ == componentRemotePortRange) && u16(val) == 0 && u16(val[2:]) == 0 {
			return fmt.Errorf("tft: packet filter component 0x%02X with port 0", typ)
		}
		if (typ == componentLocalPortRange || typ == componentRemotePortRange) && u16(val[2:]) < u16(val) {
			return fmt.Errorf("tft: packet filter component 0x%02X: high limit below low limit", typ)
		}
		switch typ {
		case componentIPv4RemoteAddress, componentIPv6RemoteAddress:
			if f.Remote.IsValid() {
				return fmt.Errorf("tft: two remote address components")
			}
			half := need / 2
			bits := maskBits(val[half:])
			if bits < 0 {
				return fmt.Errorf("tft: non-contiguous remote address mask")
			}
			a, _ := netip.AddrFromSlice(val[:half])
			p, err := a.Prefix(bits)
			if err != nil {
				return fmt.Errorf("tft: remote address: %w", err)
			}
			f.Remote = p
		case componentProtocolIdentifier:
			f.HasProtocol, f.Protocol = true, val[0]
		case componentSingleLocalPort, componentLocalPortRange:
			if f.LocalPortLo != 0 || f.LocalPortHi != 0 {
				return fmt.Errorf("tft: two local port components")
			}
			f.LocalPortLo, f.LocalPortHi = u16(val), u16(val)
			if typ == componentLocalPortRange {
				f.LocalPortHi = u16(val[2:])
			}
		case componentSingleRemotePort, componentRemotePortRange:
			if f.RemotePortLo != 0 || f.RemotePortHi != 0 {
				return fmt.Errorf("tft: two remote port components")
			}
			f.RemotePortLo, f.RemotePortHi = u16(val), u16(val)
			if typ == componentRemotePortRange {
				f.RemotePortHi = u16(val[2:])
			}
			if f.RemotePortLo == f.RemotePortHi {
				// A one-port range is the single port: one decoded form.
				f.HasRemotePort, f.RemotePort = true, f.RemotePortLo
			}
		}
	}
	if len(seen) == 0 {
		return fmt.Errorf("tft: packet filter has no components")
	}
	return nil
}
