// Package ie implements PFCP Information Elements per TS 29.244 Rel-15 §8,
// scoped to Stage A Phase 3 (PFCP layer): Association Setup, Heartbeat, and
// PDR+FAR-only Session Establishment/Modification/Deletion. No QER, URR,
// BAR, or TFT/SDF-related IEs — those are Stage B (dedicated bearers/QoS)
// and later charging phases, not this one.
//
// Wire format per §8.1.1 Figure 8.1.1-2 (3GPP-defined IE, Enterprise ID
// absent): 2-byte Type | 2-byte Length (value octets only) | Value. This
// differs from GTPv2-C IEs (internal/gtpv2/ie), which use a 1-byte Type +
// 2-byte Length + 1-byte Instance. PFCP has no per-IE Instance field and no
// grouped-IE instance-number column in its tables (verified against
// docs/specs/29244-fa0.docx Tables 7.5.2.2-1, 7.5.2.2-2, 7.5.2.3-1,
// 7.5.2.3-2 for Create PDR, PDI, Create FAR, Forwarding Parameters — none
// have an Instance column), so rule C10 does not apply to this package the
// way it applies to internal/gtpv2/ie.
package ie

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// IE type codes per TS 29.244 Rel-15 Table 8.1.2-1 ("Information Element
// Types"), extracted from docs/specs/29244-fa0.docx.
//
// Node-level IE types:
const (
	TypeCause              uint16 = 19 // Table 8.1.2-1: "19 | Cause | Fixed / Clause 8.2.1 | 1"
	TypeNodeID             uint16 = 60 // Table 8.1.2-1: "60 | Node ID | Extendable / Clause 8.2.38 | o-4"
	TypeRecoveryTimeStamp  uint16 = 96 // Table 8.1.2-1: "96 | Recovery Time Stamp | Extendable / Clause 8.2.65 | 4"
	TypeUPFunctionFeatures uint16 = 43 // Table 8.1.2-1: "43 | UP Function Features | Extendable / Clause 8.2.25 | 1"
	TypeCPFunctionFeatures uint16 = 89 // Table 8.1.2-1: "89 | CP Function Features | Extendable / Clause 8.2.58 | 1"
)

// Session-level IE types per TS 29.244 Rel-15 Table 8.1.2-1:
const (
	TypeCreatePDR                  uint16 = 1  // "1 | Create PDR | Extendable / Table 7.5.2.2-1"
	TypePDI                        uint16 = 2  // "2 | PDI | Extendable / Table 7.5.2.2-2"
	TypeCreateFAR                  uint16 = 3  // "3 | Create FAR | Extendable / Table 7.5.2.3-1"
	TypeForwardingParameters       uint16 = 4  // "4 | Forwarding Parameters | Extendable / Table 7.5.2.3-2"
	TypeCreatedPDR                 uint16 = 8  // "8 | Created PDR | Extendable / Table 7.5.3.2-1"
	TypeUpdatePDR                  uint16 = 9  // "9 | Update PDR | Extendable / Table 7.5.4.2-1"
	TypeUpdateFAR                  uint16 = 10 // "10 | Update FAR | Extendable / Table 7.5.4.3-1"
	TypeUpdateForwardingParameters uint16 = 11 // "11 | Update Forwarding Parameters | Extendable / Table 7.5.4.3-2"
	TypeRemovePDR                  uint16 = 15 // "15 | Remove PDR | Extendable / Table 7.5.4.6"
	TypeRemoveFAR                  uint16 = 16 // "16 | Remove FAR | Extendable / Table 7.5.4.7"
	TypeSourceInterface            uint16 = 20 // "20 | Source Interface | Extendable / Clause 8.2.2"
	TypeFTEID                      uint16 = 21 // "21 | F-TEID | Extendable / Clause 8.2.3"
	TypePrecedence                 uint16 = 29 // "29 | Precedence | Extendable / Clause 8.2.11"
	TypeDestinationInterface       uint16 = 42 // "42 | Destination Interface | Extendable / Clause 8.2.24"
	TypeApplyAction                uint16 = 44 // "44 | Apply Action | Extendable / Clause 8.2.26"
	TypePDRID                      uint16 = 56 // "56 | PDR ID | Extendable / Clause 8.2.36"
	TypeFSEID                      uint16 = 57 // "57 | F-SEID | Extendable / Clause 8.2.37"
	TypeOuterHeaderCreation        uint16 = 84 // "84 | Outer Header Creation | Extendable / Clause 8.2.56"
	TypeUEIPAddress                uint16 = 93 // "93 | UE IP Address | Extendable / Clause 8.2.62"
	TypeOuterHeaderRemoval         uint16 = 95 // "95 | Outer Header Removal | Extendable / Clause 8.2.64"
	TypeFARID                      uint16 = 108
	TypeNetworkInstance            uint16 = 22 // Table 8.1.2-1: "22 | Network Instance | Variable Length / Clause 8.2.4"
)

// Cause values per TS 29.244 Rel-15 §8.2.1 Table 8.2.1-1, extracted from
// docs/specs/29244-fa0.docx. Only the values this phase's message set can
// actually produce/consume are defined; other spec-defined values (68-71,
// 74-77) are out of scope (they concern F-TEID allocation-option conflicts,
// congestion, forwarding policy, etc. — none of which this phase's
// PDR+FAR-only model can trigger).
const (
	CauseRequestAccepted          uint8 = 1  // Table 8.2.1-1: "Request accepted (success)"
	CauseRequestRejected          uint8 = 64 // Table 8.2.1-1: "Request rejected (reason not specified)"
	CauseSessionContextNotFound   uint8 = 65 // Table 8.2.1-1: "Session context not found" — "returned, if the F-SEID included in a PFCP Session Modification/Deletion Request message is unknown"
	CauseMandatoryIEMissing       uint8 = 66 // Table 8.2.1-1: "Mandatory IE missing"
	CauseInvalidLength            uint8 = 68 // Table 8.2.1-1: "Invalid length"
	CauseMandatoryIEIncorrect     uint8 = 69 // Table 8.2.1-1: "Mandatory IE incorrect"
	CauseNoEstablishedAssociation uint8 = 72 // Table 8.2.1-1: "No established PFCP Association"
	CauseRuleCreationFailure      uint8 = 73 // Table 8.2.1-1: "Rule creation/modification Failure"
	CauseSystemFailure            uint8 = 77 // Table 8.2.1-1: "System failure"
)

// Node ID Type values per TS 29.244 Rel-15 §8.2.38 Table 8.2.38-2.
const (
	NodeIDTypeIPv4 uint8 = 0 // Table 8.2.38-2: "0 | IPv4 address"
)

// Source/Destination Interface values per TS 29.244 Rel-15 §8.2.2 Table
// 8.2.2-1 and §8.2.24 Table 8.2.24-1 (both tables define the same value
// set for the interface types this phase uses).
const (
	InterfaceAccess uint8 = 0 // Table 8.2.2-1 / 8.2.24-1: "Access | 0"
	InterfaceCore   uint8 = 1 // Table 8.2.2-1 / 8.2.24-1: "Core | 1"
)

// Apply Action bit flags per TS 29.244 Rel-15 §8.2.26 Figure 8.2.26-1
// octet 5. "One and only one of the DROP, FORW and BUFF flags shall be
// set to '1'" — BUFF is not used this phase (no BAR/buffering support).
const (
	ApplyActionDROP uint8 = 0x01 // §8.2.26: "Bit 1 – DROP (Drop)"
	ApplyActionFORW uint8 = 0x02 // §8.2.26: "Bit 2 – FORW (Forward)"
)

// F-TEID flag bits per TS 29.244 Rel-15 §8.2.3 Figure 8.2.3-1 octet 5.
const (
	FTEIDFlagV4   uint8 = 0x01 // §8.2.3: "Bit 1 – V4"
	FTEIDFlagV6   uint8 = 0x02 // §8.2.3: "Bit 2 – V6"
	FTEIDFlagCH   uint8 = 0x04 // §8.2.3: "Bit 3 – CH (CHOOSE)"
	FTEIDFlagCHID uint8 = 0x08 // §8.2.3: "Bit 4 – CHID (CHOOSE ID)"
)

// F-SEID flag bits per TS 29.244 Rel-15 §8.2.37 Figure 8.2.37-1 octet 5.
const (
	FSEIDFlagV6 uint8 = 0x01 // §8.2.37: "Bit 1 – V6"
	FSEIDFlagV4 uint8 = 0x02 // §8.2.37: "Bit 2 – V4"
)

// UE IP Address flag bits per TS 29.244 Rel-15 §8.2.62 Figure 8.2.62-1
// octet 5.
const (
	UEIPAddressFlagV6 uint8 = 0x01 // §8.2.62: "Bit 1 – V6"
	UEIPAddressFlagV4 uint8 = 0x02 // §8.2.62: "Bit 2 – V4"
	UEIPAddressFlagSD uint8 = 0x04 // §8.2.62: "Bit 3 – S/D ... In the PDI IE, if this bit is set to '0', this indicates a Source IP address; if this bit is set to '1', this indicates a Destination IP address."
)

// Outer Header Creation Description values per TS 29.244 Rel-15 §8.2.56
// Table 8.2.56-1, encoded as a 2-byte big-endian bitmask over octets 5-6
// (octet 5 bit 1 = value 0x0100 when the two octets are read as one
// big-endian uint16).
const (
	OHCDescGTPUUDPIPv4 uint16 = 0x0100 // Table 8.2.56-1: "5/1 | GTP-U/UDP/IPv4"
)

// Outer Header Removal Description values per TS 29.244 Rel-15 §8.2.64
// Table 8.2.64-1.
const (
	OHRDescGTPUUDPIPv4 uint8 = 0 // Table 8.2.64-1: "GTP-U/UDP/IPv4 | 0"
)

// UP Function Features bit flags per TS 29.244 Rel-15 §8.2.25 Table
// 8.2.25-1. Only FTUP is needed this phase (the UPF advertises support for
// allocating F-TEIDs via the F-TEID CHOOSE mechanism, which every uplink
// PDR in this phase's model relies on).
const (
	UPFunctionFeaturesFTUP uint8 = 0x10 // Table 8.2.25-1: "5/5 | FTUP | ... F-TEID allocation / release in the UP function is supported" — octet 5 bit 5 = 2^(5-1) = 0x10.
)

// IE is a decoded PFCP Information Element per TS 29.244 Rel-15 §8.1.1.
type IE struct {
	Type  uint16
	Value []byte
}

// Marshal encodes the IE to wire format per §8.1.1 Figure 8.1.1-2.
func (i *IE) Marshal() []byte {
	buf := make([]byte, 4+len(i.Value))
	binary.BigEndian.PutUint16(buf[0:2], i.Type)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(i.Value)))
	copy(buf[4:], i.Value)
	return buf
}

// ParseIEs decodes a sequence of IEs from b. b must be exactly the IE
// region of a message body or a grouped IE's value (already bounded by the
// caller).
func ParseIEs(b []byte) ([]*IE, error) {
	var ies []*IE
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("PFCP IE header truncated: %d bytes remain", len(b))
		}
		typ := binary.BigEndian.Uint16(b[0:2])
		length := binary.BigEndian.Uint16(b[2:4])
		b = b[4:]
		if int(length) > len(b) {
			return nil, fmt.Errorf("PFCP IE type %d value truncated: need %d, have %d", typ, length, len(b))
		}
		val := make([]byte, length)
		copy(val, b[:length])
		ies = append(ies, &IE{Type: typ, Value: val})
		b = b[length:]
	}
	return ies, nil
}

// Find returns the first IE with the given type, or nil.
func Find(ies []*IE, t uint16) *IE {
	for _, i := range ies {
		if i.Type == t {
			return i
		}
	}
	return nil
}

// FindAll returns all IEs with the given type, in order.
func FindAll(ies []*IE, t uint16) []*IE {
	var out []*IE
	for _, i := range ies {
		if i.Type == t {
			out = append(out, i)
		}
	}
	return out
}

// Children parses a grouped IE's value as child IEs per §8.1.1.
func (i *IE) Children() ([]*IE, error) {
	return ParseIEs(i.Value)
}

func newGrouped(t uint16, children ...*IE) *IE {
	var body []byte
	for _, c := range children {
		body = append(body, c.Marshal()...)
	}
	return &IE{Type: t, Value: body}
}

// ── Node-level IE constructors/accessors ────────────────────────────────

// NewCause builds a Cause IE per TS 29.244 Rel-15 §8.2.1 Figure 8.2.1-1:
// Type=19, 1-byte value.
func NewCause(cause uint8) *IE {
	return &IE{Type: TypeCause, Value: []byte{cause}}
}

// CauseValue extracts the cause byte from a Cause IE.
func (i *IE) CauseValue() (uint8, error) {
	if i.Type != TypeCause {
		return 0, fmt.Errorf("IE type %d is not Cause (%d)", i.Type, TypeCause)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Cause IE too short")
	}
	return i.Value[0], nil
}

// NewNodeIDIPv4 builds a Node ID IE with an IPv4 address per TS 29.244
// Rel-15 §8.2.38 Figure 8.2.38-1: Type=60; value = Node ID Type nibble
// (0=IPv4) in the low 4 bits of octet 5, followed by the 4-octet address
// ("If the Node ID is an IPv4 address, the Node ID value length shall be 4
// Octet").
func NewNodeIDIPv4(addr netip.Addr) *IE {
	val := make([]byte, 5)
	val[0] = NodeIDTypeIPv4
	if addr.Is4() {
		a4 := addr.As4()
		copy(val[1:5], a4[:])
	}
	return &IE{Type: TypeNodeID, Value: val}
}

// NodeIDIPv4Value extracts the IPv4 address from an IPv4-type Node ID IE.
func (i *IE) NodeIDIPv4Value() (netip.Addr, error) {
	if i.Type != TypeNodeID {
		return netip.Addr{}, fmt.Errorf("IE type %d is not Node ID (%d)", i.Type, TypeNodeID)
	}
	if len(i.Value) < 5 {
		return netip.Addr{}, fmt.Errorf("Node ID IE too short: %d bytes", len(i.Value))
	}
	if i.Value[0]&0x0F != NodeIDTypeIPv4 {
		return netip.Addr{}, fmt.Errorf("Node ID IE is not IPv4 type (type nibble %d)", i.Value[0]&0x0F)
	}
	return netip.AddrFrom4([4]byte(i.Value[1:5])), nil
}

// NewRecoveryTimeStamp builds a Recovery Time Stamp IE per TS 29.244
// Rel-15 §8.2.65 Figure 8.2.65-1: Type=96; value = 4-byte timestamp,
// "encoded in the same format as the first four octets of the 64-bit
// timestamp format as defined in clause 6 of IETF RFC 5905" — i.e. NTP
// seconds since 1900-01-01 00:00:00 UTC, big-endian. Callers must compute
// ntpSec = unixSec + 2208988800.
//
// Note: this is a distinct concept from GTPv2-C's Recovery IE (a restart
// *counter* that increments each restart, TS 29.274 §8.5) — PFCP instead
// uses a *timestamp*, per TS 29.244 §7.2.1: a peer detects UP/CP function
// restart by observing the timestamp change, not by comparing a counter.
// Do not conflate the two (see CLAUDE.md's directive for this phase).
func NewRecoveryTimeStamp(ntpSec uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, ntpSec)
	return &IE{Type: TypeRecoveryTimeStamp, Value: val}
}

// RecoveryTimeStampValue extracts the NTP timestamp from a Recovery Time
// Stamp IE.
func (i *IE) RecoveryTimeStampValue() (uint32, error) {
	if i.Type != TypeRecoveryTimeStamp {
		return 0, fmt.Errorf("IE type %d is not Recovery Time Stamp (%d)", i.Type, TypeRecoveryTimeStamp)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("Recovery Time Stamp IE too short: %d bytes", len(i.Value))
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), nil
}

// NewUPFunctionFeatures builds a UP Function Features IE per TS 29.244
// Rel-15 §8.2.25. Type=43. The IE is "Extendable" (§8.1.2: "the IE has a
// variable number of fields, and has a variable number of octets"), so a
// 1-byte value covering only octet 5 (all feature bits this phase needs)
// is spec-legal — Table 8.1.2-1's "Number of Fixed Octets"=1 for this IE
// reflects that octet 5 is the fixed/minimum portion.
func NewUPFunctionFeatures(flags uint8) *IE {
	return &IE{Type: TypeUPFunctionFeatures, Value: []byte{flags}}
}

// UPFunctionFeaturesValue decodes a UP Function Features IE's octet-5 flags.
func (i *IE) UPFunctionFeaturesValue() (uint8, error) {
	if i.Type != TypeUPFunctionFeatures {
		return 0, fmt.Errorf("IE type %d is not UP Function Features (%d)", i.Type, TypeUPFunctionFeatures)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("UP Function Features IE too short")
	}
	return i.Value[0], nil
}

// ── Session-level IE constructors/accessors ─────────────────────────────

// FSEID holds a decoded PFCP F-SEID per TS 29.244 Rel-15 §8.2.37.
type FSEID struct {
	SEID uint64
	IPv4 netip.Addr
}

// NewFSEID builds an F-SEID IE per TS 29.244 Rel-15 §8.2.37 Figure
// 8.2.37-1. Wire: flags(1)=V4 | SEID(8) | IPv4(4). IPv4-only for this
// phase (no IPv6 PDN support).
func NewFSEID(seid uint64, v4 netip.Addr) *IE {
	val := make([]byte, 9)
	val[0] = FSEIDFlagV4
	binary.BigEndian.PutUint64(val[1:9], seid)
	if v4.Is4() {
		a4 := v4.As4()
		val = append(val, a4[:]...)
	}
	return &IE{Type: TypeFSEID, Value: val}
}

// FSEIDValue decodes an F-SEID IE per TS 29.244 Rel-15 §8.2.37.
func (i *IE) FSEIDValue() (FSEID, error) {
	if i.Type != TypeFSEID {
		return FSEID{}, fmt.Errorf("IE type %d is not F-SEID (%d)", i.Type, TypeFSEID)
	}
	if len(i.Value) < 9 {
		return FSEID{}, fmt.Errorf("F-SEID IE too short: %d bytes", len(i.Value))
	}
	flags := i.Value[0]
	f := FSEID{SEID: binary.BigEndian.Uint64(i.Value[1:9])}
	if flags&FSEIDFlagV4 != 0 {
		if len(i.Value) < 13 {
			return FSEID{}, fmt.Errorf("F-SEID IE with V4=1 too short: %d bytes (need 13)", len(i.Value))
		}
		f.IPv4 = netip.AddrFrom4([4]byte(i.Value[9:13]))
	}
	return f, nil
}

// FTEIDValue holds a decoded PFCP F-TEID per TS 29.244 Rel-15 §8.2.3.
type FTEIDValue struct {
	TEID uint32
	IPv4 netip.Addr
}

// NewFTEIDChoose builds an F-TEID IE with CH=1, V4=1 per TS 29.244 Rel-15
// §8.2.3: "if this bit is set to '1', then the TEID, IPv4 address and
// IPv6 address fields shall not be present and the UP function shall
// assign an F-TEID". Used in an uplink PDI so the UPF allocates its own
// S5/S8-U TEID.
func NewFTEIDChoose() *IE {
	return &IE{Type: TypeFTEID, Value: []byte{FTEIDFlagCH | FTEIDFlagV4}}
}

// NewFTEIDv4 builds an F-TEID IE with a static IPv4 TEID per TS 29.244
// Rel-15 §8.2.3. Wire (CH=0, V4=1): flags(1) | TEID(4) | IPv4(4).
func NewFTEIDv4(teid uint32, v4 netip.Addr) *IE {
	val := make([]byte, 9)
	val[0] = FTEIDFlagV4
	binary.BigEndian.PutUint32(val[1:5], teid)
	if v4.Is4() {
		a4 := v4.As4()
		copy(val[5:9], a4[:])
	}
	return &IE{Type: TypeFTEID, Value: val}
}

// FTEIDPFCPValue decodes an F-TEID IE per TS 29.244 Rel-15 §8.2.3. Returns
// (value, isCHOOSE, error); when isCHOOSE=true, value is the zero value.
func (i *IE) FTEIDPFCPValue() (FTEIDValue, bool, error) {
	if i.Type != TypeFTEID {
		return FTEIDValue{}, false, fmt.Errorf("IE type %d is not F-TEID (%d)", i.Type, TypeFTEID)
	}
	if len(i.Value) < 1 {
		return FTEIDValue{}, false, fmt.Errorf("F-TEID IE too short")
	}
	flags := i.Value[0]
	if flags&FTEIDFlagCH != 0 {
		if flags&(FTEIDFlagV4|FTEIDFlagV6) == 0 {
			return FTEIDValue{}, false, fmt.Errorf("F-TEID CH=1 but neither V4 nor V6 set (§8.2.3)")
		}
		return FTEIDValue{}, true, nil
	}
	if len(i.Value) < 5 {
		return FTEIDValue{}, false, fmt.Errorf("F-TEID IE too short for static TEID: %d bytes", len(i.Value))
	}
	f := FTEIDValue{TEID: binary.BigEndian.Uint32(i.Value[1:5])}
	if flags&FTEIDFlagV4 != 0 {
		if len(i.Value) < 9 {
			return FTEIDValue{}, false, fmt.Errorf("F-TEID IE with V4=1 too short: %d bytes (need 9)", len(i.Value))
		}
		f.IPv4 = netip.AddrFrom4([4]byte(i.Value[5:9]))
	}
	return f, false, nil
}

// NewPDRID builds a PDR ID IE per TS 29.244 Rel-15 §8.2.36, type=56,
// 2-byte unsigned.
func NewPDRID(id uint16) *IE {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, id)
	return &IE{Type: TypePDRID, Value: val}
}

// PDRIDValue decodes a PDR ID IE.
func (i *IE) PDRIDValue() (uint16, error) {
	if i.Type != TypePDRID {
		return 0, fmt.Errorf("IE type %d is not PDR ID (%d)", i.Type, TypePDRID)
	}
	if len(i.Value) < 2 {
		return 0, fmt.Errorf("PDR ID IE too short")
	}
	return binary.BigEndian.Uint16(i.Value[0:2]), nil
}

// NewFARID builds a FAR ID IE per TS 29.244 Rel-15 §8.2.74, type=108,
// 4-byte unsigned.
func NewFARID(id uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, id)
	return &IE{Type: TypeFARID, Value: val}
}

// FARIDValue decodes a FAR ID IE.
func (i *IE) FARIDValue() (uint32, error) {
	if i.Type != TypeFARID {
		return 0, fmt.Errorf("IE type %d is not FAR ID (%d)", i.Type, TypeFARID)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("FAR ID IE too short")
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), nil
}

// NewPrecedence builds a Precedence IE per TS 29.244 Rel-15 §8.2.11,
// type=29, 4-byte unsigned. Lower value = higher priority.
func NewPrecedence(p uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, p)
	return &IE{Type: TypePrecedence, Value: val}
}

// PrecedenceValue decodes a Precedence IE.
func (i *IE) PrecedenceValue() (uint32, error) {
	if i.Type != TypePrecedence {
		return 0, fmt.Errorf("IE type %d is not Precedence (%d)", i.Type, TypePrecedence)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("Precedence IE too short")
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), nil
}

// NewSourceInterface builds a Source Interface IE per TS 29.244 Rel-15
// §8.2.2, type=20. value: 4-bit interface type in the low nibble of
// octet 5 (bits 1-4 per Figure 8.2.2-1); use Interface* constants.
func NewSourceInterface(iface uint8) *IE {
	return &IE{Type: TypeSourceInterface, Value: []byte{iface & 0x0F}}
}

// SourceInterfaceValue decodes a Source Interface IE.
func (i *IE) SourceInterfaceValue() (uint8, error) {
	if i.Type != TypeSourceInterface {
		return 0, fmt.Errorf("IE type %d is not Source Interface (%d)", i.Type, TypeSourceInterface)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Source Interface IE too short")
	}
	return i.Value[0] & 0x0F, nil
}

// NewDestinationInterface builds a Destination Interface IE per TS 29.244
// Rel-15 §8.2.24, type=42. Same 4-bit-nibble encoding as Source Interface.
func NewDestinationInterface(iface uint8) *IE {
	return &IE{Type: TypeDestinationInterface, Value: []byte{iface & 0x0F}}
}

// DestinationInterfaceValue decodes a Destination Interface IE.
func (i *IE) DestinationInterfaceValue() (uint8, error) {
	if i.Type != TypeDestinationInterface {
		return 0, fmt.Errorf("IE type %d is not Destination Interface (%d)", i.Type, TypeDestinationInterface)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Destination Interface IE too short")
	}
	return i.Value[0] & 0x0F, nil
}

// NewApplyAction builds an Apply Action IE per TS 29.244 Rel-15 §8.2.26,
// type=44. flags: OR of ApplyActionDROP/ApplyActionFORW (this phase never
// sets BUFF/NOCP/DUPL — no BAR/buffering support).
func NewApplyAction(flags uint8) *IE {
	return &IE{Type: TypeApplyAction, Value: []byte{flags}}
}

// ApplyActionValue decodes an Apply Action IE.
func (i *IE) ApplyActionValue() (uint8, error) {
	if i.Type != TypeApplyAction {
		return 0, fmt.Errorf("IE type %d is not Apply Action (%d)", i.Type, TypeApplyAction)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Apply Action IE too short")
	}
	return i.Value[0], nil
}

// OuterHeaderCreation holds a decoded Outer Header Creation IE (this
// phase only decodes/encodes the GTP-U/UDP/IPv4 case).
type OuterHeaderCreation struct {
	Description uint16
	TEID        uint32
	IPv4        netip.Addr
}

// NewOuterHeaderCreation builds an Outer Header Creation IE per TS 29.244
// Rel-15 §8.2.56, type=84. For GTP-U/UDP/IPv4: wire = Description(2) |
// TEID(4) | IPv4(4).
func NewOuterHeaderCreation(desc uint16, teid uint32, v4 netip.Addr) *IE {
	val := make([]byte, 6)
	binary.BigEndian.PutUint16(val[0:2], desc)
	binary.BigEndian.PutUint32(val[2:6], teid)
	if v4.Is4() {
		a4 := v4.As4()
		val = append(val, a4[:]...)
	}
	return &IE{Type: TypeOuterHeaderCreation, Value: val}
}

// OuterHeaderCreationValue decodes an Outer Header Creation IE (GTP-U/UDP/IPv4 case).
func (i *IE) OuterHeaderCreationValue() (OuterHeaderCreation, error) {
	if i.Type != TypeOuterHeaderCreation {
		return OuterHeaderCreation{}, fmt.Errorf("IE type %d is not Outer Header Creation (%d)", i.Type, TypeOuterHeaderCreation)
	}
	if len(i.Value) < 6 {
		return OuterHeaderCreation{}, fmt.Errorf("Outer Header Creation IE too short: %d bytes", len(i.Value))
	}
	ohc := OuterHeaderCreation{
		Description: binary.BigEndian.Uint16(i.Value[0:2]),
		TEID:        binary.BigEndian.Uint32(i.Value[2:6]),
	}
	if ohc.Description == OHCDescGTPUUDPIPv4 {
		if len(i.Value) < 10 {
			return OuterHeaderCreation{}, fmt.Errorf("Outer Header Creation GTP-U/UDP/IPv4 too short: %d bytes (need 10)", len(i.Value))
		}
		ohc.IPv4 = netip.AddrFrom4([4]byte(i.Value[6:10]))
	}
	return ohc, nil
}

// NewUEIPAddressDest builds a UE IP Address IE per TS 29.244 Rel-15
// §8.2.62 Figure 8.2.62-1, marked as a Destination address (S/D=1) for use
// in a downlink PDI to match packets whose destination is the UE's
// address. Type=93; wire: flags(1)=V4|SD | IPv4(4).
func NewUEIPAddressDest(v4 netip.Addr) *IE {
	val := make([]byte, 1, 5)
	val[0] = UEIPAddressFlagV4 | UEIPAddressFlagSD
	if v4.Is4() {
		a4 := v4.As4()
		val = append(val, a4[:]...)
	}
	return &IE{Type: TypeUEIPAddress, Value: val}
}

// UEIPAddressValue decodes a UE IP Address IE's IPv4 address (this phase
// only handles the V4 case).
func (i *IE) UEIPAddressValue() (netip.Addr, error) {
	if i.Type != TypeUEIPAddress {
		return netip.Addr{}, fmt.Errorf("IE type %d is not UE IP Address (%d)", i.Type, TypeUEIPAddress)
	}
	if len(i.Value) < 1 {
		return netip.Addr{}, fmt.Errorf("UE IP Address IE too short")
	}
	if i.Value[0]&UEIPAddressFlagV4 == 0 {
		return netip.Addr{}, fmt.Errorf("UE IP Address IE has no IPv4 address (V4 flag not set)")
	}
	if len(i.Value) < 5 {
		return netip.Addr{}, fmt.Errorf("UE IP Address IE with V4=1 too short: %d bytes (need 5)", len(i.Value))
	}
	return netip.AddrFrom4([4]byte(i.Value[1:5])), nil
}

// NewOuterHeaderRemoval builds an Outer Header Removal IE per TS 29.244
// Rel-15 §8.2.64, type=95, 1-byte description.
func NewOuterHeaderRemoval(desc uint8) *IE {
	return &IE{Type: TypeOuterHeaderRemoval, Value: []byte{desc}}
}

// NewNetworkInstance builds a Network Instance IE per TS 29.244 Rel-15
// §8.2.4 Figure 8.2.4-1: type=22, value = an OctetString "identifier which
// uniquely identifies a particular Network instance (e.g. PDN instance) in
// the UP function. It may be encoded as a Domain Name or an Access Point
// Name (APN) as per clause 9.1 of 3GPP TS 23.003" — this project uses the
// APN name verbatim. Used O(ptional) in both a PDI (Table 7.5.2.2-2, "to
// match for the incoming packet") and a FAR's Forwarding Parameters
// (Table 7.5.2.3-2, "towards which to send the outgoing packet") — this
// codebase only sets it on the uplink FAR's Forwarding Parameters (see
// internal/smf/dataplane.PFCPProvisioner), since that is what lets the UPF
// resolve which local SGi interface a session's uplink traffic egresses
// through (see docs/compliance/phase4-xdp-ebpf-dataplane.md's fix-up
// addendum).
func NewNetworkInstance(name string) *IE {
	return &IE{Type: TypeNetworkInstance, Value: []byte(name)}
}

// NetworkInstanceValue extracts the identifier string from a Network
// Instance IE.
func (i *IE) NetworkInstanceValue() (string, error) {
	if i.Type != TypeNetworkInstance {
		return "", fmt.Errorf("IE type %d is not Network Instance (%d)", i.Type, TypeNetworkInstance)
	}
	return string(i.Value), nil
}

// ── Grouped IE constructors ──────────────────────────────────────────────

// NewPDI builds a PDI grouped IE per TS 29.244 Rel-15 Table 7.5.2.2-2,
// type=2.
func NewPDI(children ...*IE) *IE { return newGrouped(TypePDI, children...) }

// NewForwardingParameters builds a Forwarding Parameters grouped IE per
// TS 29.244 Rel-15 Table 7.5.2.3-2, type=4.
func NewForwardingParameters(children ...*IE) *IE {
	return newGrouped(TypeForwardingParameters, children...)
}

// NewCreatePDR builds a Create PDR grouped IE per TS 29.244 Rel-15 Table
// 7.5.2.2-1, type=1. M-IEs: PDR ID, Precedence, PDI. Outer Header Removal
// is C ("present if the UP function is required to remove one or more
// outer header(s)"). FAR ID is C ("present if the Activate Predefined
// Rules IE is not included" — this phase never uses predefined rules, so
// FAR ID is always included).
func NewCreatePDR(children ...*IE) *IE { return newGrouped(TypeCreatePDR, children...) }

// NewCreateFAR builds a Create FAR grouped IE per TS 29.244 Rel-15 Table
// 7.5.2.3-1, type=3. M-IEs: FAR ID, Apply Action. Forwarding Parameters is
// C ("present when the Apply Action requests the packets to be
// forwarded").
func NewCreateFAR(children ...*IE) *IE { return newGrouped(TypeCreateFAR, children...) }

// NewCreatedPDR builds a Created PDR grouped IE per TS 29.244 Rel-15
// Table 7.5.3.2-1, type=8. M: PDR ID. C: Local F-TEID ("If the UP function
// allocates the F-TEID, this IE shall be present").
func NewCreatedPDR(children ...*IE) *IE { return newGrouped(TypeCreatedPDR, children...) }

// NewUpdateFAR builds an Update FAR grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.3-1, type=10. M: FAR ID. C: Apply Action, Update Forwarding
// Parameters ("The IEs which do not need to be modified shall not be
// included in the Update PDR/FAR IE" — same NOTE applies to Update FAR per
// Table 7.5.4.2-1/7.5.4.3-1's shared drafting pattern).
func NewUpdateFAR(children ...*IE) *IE { return newGrouped(TypeUpdateFAR, children...) }

// NewUpdateForwardingParameters builds an Update Forwarding Parameters
// grouped IE per TS 29.244 Rel-15 Table 7.5.4.3-2, type=11 — the Update
// FAR analogue of Forwarding Parameters (type=4), used when a
// previously-created FAR's forwarding instructions (destination interface
// / outer header creation) change.
func NewUpdateForwardingParameters(children ...*IE) *IE {
	return newGrouped(TypeUpdateForwardingParameters, children...)
}
