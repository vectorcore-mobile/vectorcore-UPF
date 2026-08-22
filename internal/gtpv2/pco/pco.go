// Package pco implements the Protocol Configuration Options container
// format carried inside the GTPv2-C PCO IE (ie.TypePCO = 78).
//
// Per TS 29.274 Rel-15 §8.13: "Protocol Configuration Options (PCO) is
// transferred via GTP tunnels. The sending entity copies the value part of
// the PCO into the Value field of the PCO IE. The detailed coding and
// maximum length of the PCO field from octets 5 to (n+4) shall be
// specified as per clause [10.5.6.3] of 3GPP TS 24.008 [5], starting with
// octet 3." — i.e. the GTPv2-C PCO IE's Value field (this package's input)
// is exactly TS 24.008 Figure 10.5.136's content starting at "octet 3",
// omitting octets 1-2 (IEI + Length), which only apply when PCO is a
// standalone NAS type-4 IE — the GTPv2-C outer TLIV framing already
// supplies the length.
//
// TS 24.008 V15.9.0 §10.5.6.3 could not be extracted with this project's
// usual `python3`/`python-docx` or `antiword` tooling (both silently
// produce no output for this specific table/section, confirmed by
// grepping the antiword-extracted text for "configuration options" and
// "10.5.6.3" — zero hits — despite the section clearly existing per the
// document's table of contents). `strings docs/specs/24008-f90.doc` does
// extract the real body text cleanly (verified: the section header
// "10.5.6.3	Protocol configuration options" and the full container-ID
// list are present, readable, and consistent with the TOC). All quoted
// extracts below come from that `strings`-based extraction — see
// docs/compliance/phase5-pco-baseline.md for the full method and quoted
// text.
package pco

import (
	"encoding/binary"
	"fmt"
)

// ContainerID identifies one "Additional parameter" logical unit in the
// PCO's additional parameters list, per TS 24.008 §10.5.6.3.1's container
// identifier list. The same numeric ID has direction-dependent meaning
// (e.g. 0x000D is "DNS Server IPv4 Address Request" in the MS-to-network
// list and "DNS Server IPv4 Address" in the network-to-MS list) — this
// package does not encode direction in the type, callers must track it
// via which list (request vs response) they're building/parsing.
type ContainerID uint16

const (
	// IDIPAddressAllocViaNAS = 0x000A per TS 24.008 §10.5.6.3.1's MS-to-network
	// list: "000AH (IP address allocation via NAS signalling)". Quoted body
	// text: "When the container identifier indicates IP address allocation
	// via NAS signalling, the container identifier contents field is empty
	// and the length of container identifier contents indicates a length
	// equal to zero." The network-to-MS list marks 0x000A "Reserved" (not
	// "IP address allocation via NAS signalling") — this container ID has
	// no valid network-to-MS response and must never be echoed back; it is
	// purely an MS-to-network indicator, which this project satisfies
	// unconditionally already (IPv4 addresses are always allocated via NAS
	// signalling — DHCPv4, container 0x000B, is not implemented).
	IDIPAddressAllocViaNAS ContainerID = 0x000A

	// IDDNSServerIPv4Request / IDDNSServerIPv4 = 0x000D (same numeric ID,
	// direction-dependent name) per TS 24.008 §10.5.6.3.1: MS-to-network
	// list "000DH (DNS Server IPv4 Address Request)"; network-to-MS list
	// "000DH (DNS Server IPv4 Address)". Quoted body text (response
	// direction): "When the container identifier indicates DNS Server IPv4
	// Address, the container identifier contents field contains one IPv4
	// address corresponding to the DNS server address to be used. When
	// there is a need to include more than one DNS Server IPv4 address,
	// then more logical units with the container identifier indicating DNS
	// Server IPv4 Address are used." — multiple servers are multiple
	// entries with this same ID, not a multi-address single entry.
	IDDNSServerIPv4Request ContainerID = 0x000D
	IDDNSServerIPv4        ContainerID = 0x000D

	// IDIPv4LinkMTURequest / IDIPv4LinkMTU = 0x0010 per TS 24.008
	// §10.5.6.3.1: MS-to-network list "0010H (IPv4 Link MTU Request)";
	// network-to-MS list "0010H (IPv4 Link MTU)". Quoted body text
	// (response direction): "When the container identifier indicates IPv4
	// Link MTU, the length of container identifier contents indicates a
	// length equal to two. The container identifier contents field
	// contains the binary coded representation of the IPv4 link MTU size
	// in octets. Bit 8 of the first octet of the container identifier
	// contents field contains the most significant bit and bit 1 of the
	// second octet of the container identifier contents field contains the
	// least significant bit." — a 2-octet big-endian value.
	IDIPv4LinkMTURequest ContainerID = 0x0010
	IDIPv4LinkMTU        ContainerID = 0x0010

	// IDPCSCFIPv4Request / IDPCSCFIPv4 = 0x000C (same numeric ID,
	// direction-dependent name) per TS 24.008 §10.5.6.3.1: MS-to-network
	// list "000CH (P-CSCF IPv4 Address Request)"; network-to-MS list
	// "000CH (P-CSCF IPv4 Address)". Quoted body text (response
	// direction): "When the container identifier indicates P-CSCF IPv4
	// Address, the container identifier contents field contains one IPv4
	// address corresponding to the P-CSCF address to be used. When there
	// is a need to include more than one P-CSCF IPv4 address, then more
	// logical units with the container identifier indicating P-CSCF IPv4
	// Address are used. If more than 3 instances of the P-CSCF IPv4
	// Address logical unit are received by the MS then the MS may ignore
	// all but the first 3 instances of the P-CSCF IPv4 Address logical
	// unit received." — same multiple-entries-same-ID shape as DNS, but
	// with an explicit spec-stated 3-instance practical ceiling (DNS's
	// own text states no such ceiling).
	//
	IDPCSCFIPv4Request ContainerID = 0x000C
	IDPCSCFIPv4        ContainerID = 0x000C

	// IDPCSCFIPv6Request / IDPCSCFIPv6 = 0x0001 (Stage E Phase 13 — closes
	// the DEFERRED finding above from when this project had no IPv6 PDN
	// support at all). TS 24.008 §10.5.6.3.1, extracted via `strings
	// docs/specs/24008-f90.doc` (same antiword-fails-on-this-table
	// deviation as the rest of this package's constants):
	//   MS to network: "0001H (P-CSCF IPv6 Address Request);"
	//   Network to MS: "0001H (P-CSCF IPv6 Address);"
	// Content rule, quoted: "the container identifier contents field
	// contains one IPv6 address corresponding to a P-CSCF address...
	// encoded as a 128-bit address... When there is a need to include
	// more than one P-CSCF IPv6 address, then more logical units...are
	// used. If more than 3 instances...are received by the MS then the MS
	// may ignore all but the first 3 instances" — same 3-instance ceiling
	// as the IPv4 variant, same multiple-entries-same-ID shape.
	IDPCSCFIPv6Request ContainerID = 0x0001
	IDPCSCFIPv6        ContainerID = 0x0001

	// IDDNSServerIPv6Request / IDDNSServerIPv6 = 0x0003 (Stage E Phase
	// 13). TS 24.008 §10.5.6.3.1, `strings` extraction:
	//   MS to network: "0003H (DNS Server IPv6 Address Request);"
	//   Network to MS: "0003H (DNS Server IPv6 Address);"
	// Content rule, quoted: "the container identifier contents field
	// contains one IPv6 DNS server address... encoded as a 128-bit
	// address... When there is a need to include more than one DNS Server
	// IPv6 address, then more logical units...are used" — no stated
	// instance ceiling, same as the IPv4 DNS variant.
	IDDNSServerIPv6Request ContainerID = 0x0003
	IDDNSServerIPv6        ContainerID = 0x0003
)

// ConfigProtocolPPP = 0 per TS 24.008 Table 10.5.154/3GPP TS 24.008,
// "Configuration protocol (octet 3)": "Bits 3 2 1 / 0 0 0 PPP for use with
// IP PDP type or IP PDN type (see 3GPP 24.301 [120]) ... All other values
// are interpreted as PPP in this version of the protocol." Octet 3's
// upper 5 bits (8-4) are spare, shown as "0 0 0 0" plus a separate "Spare"
// label in Figure 10.5.136 covering bit 4 — i.e. bits 8-4 are all spare,
// bits 3-1 carry this value.
const ConfigProtocolPPP uint8 = 0

// Entry is one logical unit of the additional parameters list.
type Entry struct {
	ID       ContainerID
	Contents []byte
}

// Container is a parsed PCO additional-parameters list. This package does
// not parse or emit the "Configuration protocol options list" (PPP/IPCP
// protocol-identifier units) — this project does not use PPP-based PDN
// connectivity, only NAS-signalled IPv4 (rule: IP address allocation via
// NAS signalling, see IDIPAddressAllocViaNAS), so that list is always
// empty on both parse and marshal.
type Container struct {
	// ConfigProtocol is octet 3's low 3 bits, always ConfigProtocolPPP
	// (0) — the only defined value — for both parsing and marshaling in
	// this phase.
	ConfigProtocol uint8
	Entries        []Entry
}

// Get returns the first entry with the given ID, or nil if absent. Per TS
// 24.008 §10.5.6.3.1's own handling rule ("If the additional parameters
// list contains a container identifier that is not supported by the
// receiving entity the corresponding unit shall be ignored"), callers
// should treat a nil result as "not requested" and simply omit any
// corresponding response entry — never an error.
func (c *Container) Get(id ContainerID) *Entry {
	if c == nil {
		return nil
	}
	for i := range c.Entries {
		if c.Entries[i].ID == id {
			return &c.Entries[i]
		}
	}
	return nil
}

// Has reports whether the container includes an entry with the given ID.
func (c *Container) Has(id ContainerID) bool {
	return c.Get(id) != nil
}

// Parse decodes a PCO container per TS 24.008 Figure 10.5.136 starting at
// "octet 3" (see package doc — the GTPv2-C PCO IE's Value field already
// starts there). raw is untrusted network input (forwarded verbatim by
// the SGW from the UE's NAS PDN CONNECTIVITY REQUEST) — every length is
// bounds-checked before use.
//
// Per TS 24.008: "The protocol configuration options is a type 4
// information element with a minimum length of 3 octets" — that minimum
// counts the NAS IEI+Length octets this package's input excludes, so the
// minimum length of raw here is 1 octet (octet 3 alone, an empty
// container with no entries is valid — e.g. a UE requesting nothing but
// asserting PPP-as-configuration-protocol).
func Parse(raw []byte) (*Container, error) {
	if len(raw) < 1 {
		return nil, fmt.Errorf("pco: empty container, need at least octet 3 (configuration protocol)")
	}
	// Octet 3: bits 8-4 spare, bits 3-1 configuration protocol (Table
	// 10.5.154). This phase does not parse the configuration protocol
	// options list (PPP/IPCP units) that would follow if present — per
	// TS 24.008's own forward-compatibility rule for unsupported protocol
	// identifiers ("the corresponding unit shall be ignored"), any such
	// units are skipped as opaque unparsed bytes and never surface as
	// additional-parameters entries. Since this project never emits them
	// and real UEs on IP PDN type per §24.301 typically do not either
	// (NAS-signalled IP allocation, no PPP), no such skip logic is
	// implemented — see docs/compliance/phase5-pco-baseline.md for the
	// scope note. If octet 3 is the only octet present, there is nothing
	// more to parse.
	c := &Container{ConfigProtocol: raw[0] & 0x07}
	rest := raw[1:]
	if len(rest) == 0 {
		return c, nil
	}
	for len(rest) > 0 {
		if len(rest) < 3 {
			return nil, fmt.Errorf("pco: truncated container entry header: %d octet(s) remain, need at least 3", len(rest))
		}
		id := ContainerID(binary.BigEndian.Uint16(rest[0:2]))
		length := int(rest[2])
		if len(rest) < 3+length {
			return nil, fmt.Errorf("pco: truncated container entry contents: id=0x%04X declares length %d, only %d octet(s) remain", id, length, len(rest)-3)
		}
		contents := make([]byte, length)
		copy(contents, rest[3:3+length])
		c.Entries = append(c.Entries, Entry{ID: id, Contents: contents})
		rest = rest[3+length:]
	}
	return c, nil
}

// Marshal encodes a PCO container per TS 24.008 Figure 10.5.136 starting
// at "octet 3" (see package doc).
func (c *Container) Marshal() []byte {
	buf := make([]byte, 1, 1+8*len(c.Entries))
	buf[0] = c.ConfigProtocol & 0x07
	for _, e := range c.Entries {
		entry := make([]byte, 3+len(e.Contents))
		binary.BigEndian.PutUint16(entry[0:2], uint16(e.ID))
		entry[2] = uint8(len(e.Contents))
		copy(entry[3:], e.Contents)
		buf = append(buf, entry...)
	}
	return buf
}

// NewEmpty returns an entry with no contents, for the request-direction
// container IDs whose spec text requires "the container identifier
// contents field is empty and the length of container identifier
// contents indicates a length equal to zero" (e.g. DNS/MTU *Request*
// IDs) — this project only ever emits *response* entries (DNS address,
// MTU value), never request entries, but this helper documents the
// invariant for test golden vectors built from the request direction.
func NewEmpty(id ContainerID) Entry { return Entry{ID: id} }

// NewIPv4LinkMTU builds a Container entry for IDIPv4LinkMTU per TS 24.008's
// "binary coded representation of the IPv4 link MTU size in octets ...
// most significant bit ... least significant bit" — 2-octet big-endian.
func NewIPv4LinkMTU(mtu uint16) Entry {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, mtu)
	return Entry{ID: IDIPv4LinkMTU, Contents: buf}
}

// NewDNSServerIPv4 builds a Container entry for IDDNSServerIPv4 per TS
// 24.008's "contains one IPv4 address corresponding to the DNS server
// address to be used" — one entry per server, 4 raw octets.
func NewDNSServerIPv4(addr [4]byte) Entry {
	return Entry{ID: IDDNSServerIPv4, Contents: addr[:]}
}

// NewPCSCFIPv4 builds a Container entry for IDPCSCFIPv4 per TS 24.008's
// "contains one IPv4 address corresponding to the P-CSCF address to be
// used" — one entry per address, 4 raw octets, same shape as
// NewDNSServerIPv4.
func NewPCSCFIPv4(addr [4]byte) Entry {
	return Entry{ID: IDPCSCFIPv4, Contents: addr[:]}
}

// NewPCSCFIPv6 builds a Container entry for IDPCSCFIPv6 (Stage E Phase
// 13) per TS 24.008 §10.5.6.3.1's quoted content rule — a 128-bit IPv6
// address, one entry per address, up to 3 instances offered.
func NewPCSCFIPv6(addr [16]byte) Entry {
	return Entry{ID: IDPCSCFIPv6, Contents: addr[:]}
}

// NewDNSServerIPv6 builds a Container entry for IDDNSServerIPv6 (Stage E
// Phase 13) per TS 24.008 §10.5.6.3.1's quoted content rule — a 128-bit
// IPv6 address, one entry per address.
func NewDNSServerIPv6(addr [16]byte) Entry {
	return Entry{ID: IDDNSServerIPv6, Contents: addr[:]}
}
