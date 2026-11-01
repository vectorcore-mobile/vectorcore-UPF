// Package ie implements PFCP Information Elements per TS 29.244 Rel-15 §8.
// Stage A Phase 3 (PFCP layer) added Association Setup, Heartbeat, and
// PDR+FAR-only Session Establishment/Modification/Deletion. Stage B Phase
// 7 added QER (Create QER, QER ID, QER Correlation ID, Gate Status, MBR,
// GBR, Transport Level Marking) for local PCEF QoS enforcement. Stage B
// Phase 8's downlink-classification fix-up added SDF Filter (§8.2.5, in a
// deliberately scoped-down protocol+remote-port form — see SDFFilter's
// doc comment) so a dedicated bearer's downlink PDR can be told apart from
// the default bearer's. Still not implemented: URR (usage
// reporting/charging) and BAR (buffering) — later charging phases.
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

	"vectorcore-upf/internal/ipfilter"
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

	// QER (Stage B Phase 7) per Table 8.1.2-1, extracted from
	// docs/specs/29244-fa0.docx.
	TypeCreateQER             uint16 = 7   // "7 | Create QER | Extendable / Table 7.5.2.5-1"
	TypeGateStatus            uint16 = 25  // "25 | Gate Status | Extendable / Clause 8.2.7 | 1"
	TypeMBR                   uint16 = 26  // "26 | MBR | Extendable / Clause 8.2.8 | 10"
	TypeGBR                   uint16 = 27  // "27 | GBR | Extendable / Clause 8.2.9 | 10"
	TypeQERCorrelationID      uint16 = 28  // "28 | QER Correlation ID | Extendable / Clause 8.2.10 | 4"
	TypeTransportLevelMarking uint16 = 30  // "30 | Transport Level Marking | Extendable / Clause 8.2.12"
	TypeQERID                 uint16 = 109 // "109 | QER ID | Extendable / Clause 8.2.75 | 4"

	// TypeHeaderEnrichment (Stage F Phase 14) per Table 8.1.2-1, extracted
	// via the document.xml byte-offset method: Figure 8.2.67-1's own octet
	// 1-2 field reads "Type = 98 (decimal)".
	TypeHeaderEnrichment uint16 = 98

	// TypeRemoveQER (Stage B Phase 8 — dedicated bearer removal) per Table
	// 8.1.2-1: "18 | Remove QER | Extendable / Table 7.5.4.9". RemovePDR
	// (15) and RemoveFAR (16) are already defined above (Stage A Phase 3).
	TypeRemoveQER uint16 = 18

	// TypeUpdateQER (Stage C Phase 9b — RAR-driven default-bearer QoS
	// re-provisioning) per Table 8.1.2-1: "14 | Update QER | Extendable /
	// Table 7.5.4.5 | Not Applicable".
	TypeUpdateQER uint16 = 14

	// TypeSDFFilter (Stage B Phase 8 downlink-classification fix-up) per
	// Table 8.1.2-1 row 75: "23 | SDF Filter | Extendable / Clause 8.2.5 |
	// v+2-4". Carried in a PDI (Table 7.5.2.2-2) to classify a downlink
	// PDR's traffic — see NewSDFFilter's doc comment for this project's
	// deliberately scoped-down content encoding.
	TypeSDFFilter uint16 = 23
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

// UPFeatures is the UP Function Features bitmask per TS 29.244 Rel-15
// §8.2.25: octet 5 in the low byte, octet 6 in the high byte. Figure
// 8.2.25-1: "5 to 6 | Supported-Features". Feature "o/b" is bit b of
// octet o, i.e. 2^(b-1) in that octet. Bits extracted from Table 8.2.25-1
// (FTUP and HEEU via the document.xml byte-offset method in earlier
// phases; TREU, PDIU and QUOAC for audit C-4, see
// docs/compliance/c4-final-unit-indication.md).
type UPFeatures uint16

const (
	UPFunctionFeaturesFTUP  UPFeatures = 0x0010 // "5/5 | FTUP | ... F-TEID allocation / release in the UP function is supported by the UP function."
	UPFunctionFeaturesHEEU  UPFeatures = 0x0040 // "5/7 | HEEU | ... Header Enrichment of Uplink traffic is supported by the UP function."
	UPFunctionFeaturesTREU  UPFeatures = 0x0080 // "5/8 | TREU | ... Traffic Redirection Enforcement in the UP function is supported by the UP function."
	UPFunctionFeaturesPDIU  UPFeatures = 0x0200 // "6/2 | PDIU | ... Support of PDI optimised signalling in UP function (see clause 5.2.1A.2)."
	UPFunctionFeaturesQUOAC UPFeatures = 0x0800 // "6/4 | QUOAC | ... The UP function supports being provisioned with the Quota Action to apply when reaching quotas."
)

// Gate Status values per TS 29.244 Rel-15 §8.2.7 Tables 8.2.7-1 (UL Gate)
// and 8.2.7-2 (DL Gate) — the same value set for both directions.
const (
	GateOpen   uint8 = 0 // Table 8.2.7-1/8.2.7-2: "OPEN | 0"
	GateClosed uint8 = 1 // Table 8.2.7-1/8.2.7-2: "CLOSED | 1"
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
// Rel-15 §8.2.25, type=43, with both Supported-Features octets (Figure
// 8.2.25-1: "5 to 6 | Supported-Features").
func NewUPFunctionFeatures(f UPFeatures) *IE {
	return &IE{Type: TypeUPFunctionFeatures, Value: []byte{byte(f), byte(f >> 8)}}
}

// UPFunctionFeaturesValue decodes a UP Function Features IE. A peer that
// sends only octet 5 (an older release) supports nothing in octet 6.
// §8.2.25: "Spare bits shall be ignored by the receiver."
func (i *IE) UPFunctionFeaturesValue() (UPFeatures, error) {
	if i.Type != TypeUPFunctionFeatures {
		return 0, fmt.Errorf("IE type %d is not UP Function Features (%d)", i.Type, TypeUPFunctionFeatures)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("UP Function Features IE too short")
	}
	f := UPFeatures(i.Value[0])
	if len(i.Value) >= 2 {
		f |= UPFeatures(i.Value[1]) << 8
	}
	return f, nil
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

// NewUEIPAddressDestV6 builds a downlink-matching UE IP Address IE
// carrying only an IPv6 address, per §8.2.62 Figure 8.2.62-1: flags(1)=
// V6|SD | IPv6(16). IPv6D (bit 4) is left 0 — "otherwise the UP function
// shall consider IPv6 prefix is default /64" (quoted extract, same figure)
// — this project never allocates any other length (Stage E Phase 13).
// Per the spec's own note on this IE, "the UP function shall only use the
// IPv6 prefix part and ignore the interface identifier part" when
// matching, so a zero/placeholder Interface Identifier here is correct.
func NewUEIPAddressDestV6(v6 netip.Addr) *IE {
	val := make([]byte, 1, 17)
	val[0] = UEIPAddressFlagV6 | UEIPAddressFlagSD
	a16 := v6.As16()
	val = append(val, a16[:]...)
	return &IE{Type: TypeUEIPAddress, Value: val}
}

// NewUEIPAddressDestV4V6 builds a downlink-matching UE IP Address IE
// carrying both addresses (PDN type IPv4v6), per §8.2.62 Figure 8.2.62-1's
// field order: IPv4 address first ("m to (m+3)"), then IPv6 address ("p to
// (p+15)") — the reverse order from GTPv2-C's PAA IE, verified
// independently (see internal/gtpv2/ie.NewPAAIPv4v6's own doc comment).
func NewUEIPAddressDestV4V6(v4, v6 netip.Addr) *IE {
	val := make([]byte, 1, 21)
	val[0] = UEIPAddressFlagV4 | UEIPAddressFlagV6 | UEIPAddressFlagSD
	a4 := v4.As4()
	val = append(val, a4[:]...)
	a16 := v6.As16()
	val = append(val, a16[:]...)
	return &IE{Type: TypeUEIPAddress, Value: val}
}

// UEIPAddress is a decoded UE IP Address IE, both address families
// present when the PDI matched a dual-stack (IPv4v6) session.
type UEIPAddress struct {
	IPv4 netip.Addr
	IPv6 netip.Addr
}

// UEIPAddressValue decodes a UE IP Address IE's address(es) per §8.2.62
// Figure 8.2.62-1's field order (IPv4 field before IPv6 field when both
// flags are set).
func (i *IE) UEIPAddressValue() (UEIPAddress, error) {
	if i.Type != TypeUEIPAddress {
		return UEIPAddress{}, fmt.Errorf("IE type %d is not UE IP Address (%d)", i.Type, TypeUEIPAddress)
	}
	if len(i.Value) < 1 {
		return UEIPAddress{}, fmt.Errorf("UE IP Address IE too short")
	}
	flags := i.Value[0]
	var out UEIPAddress
	off := 1
	if flags&UEIPAddressFlagV4 != 0 {
		if len(i.Value) < off+4 {
			return UEIPAddress{}, fmt.Errorf("UE IP Address IE with V4=1 too short: %d bytes (need %d)", len(i.Value), off+4)
		}
		out.IPv4 = netip.AddrFrom4([4]byte(i.Value[off : off+4]))
		off += 4
	}
	if flags&UEIPAddressFlagV6 != 0 {
		if len(i.Value) < off+16 {
			return UEIPAddress{}, fmt.Errorf("UE IP Address IE with V6=1 too short: %d bytes (need %d)", len(i.Value), off+16)
		}
		out.IPv6 = netip.AddrFrom16([16]byte(i.Value[off : off+16]))
		off += 16
	}
	if flags&(UEIPAddressFlagV4|UEIPAddressFlagV6) == 0 {
		return UEIPAddress{}, fmt.Errorf("UE IP Address IE has neither V4 nor V6 flag set")
	}
	return out, nil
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

// NewQERID builds a QER ID IE per TS 29.244 Rel-15 §8.2.75 Figure 8.2.75-1:
// type=109, 4-byte unsigned. "It shall contain a QoS Enforcement Rule ID."
// Used both as the QER's own identifying IE inside a Create QER grouped IE
// and, per Table 7.5.2.2-1, as an optional child of a Create PDR to
// associate that PDR with the QER(s) it should be governed by.
func NewQERID(id uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, id)
	return &IE{Type: TypeQERID, Value: val}
}

// QERIDValue decodes a QER ID IE.
func (i *IE) QERIDValue() (uint32, error) {
	if i.Type != TypeQERID {
		return 0, fmt.Errorf("IE type %d is not QER ID (%d)", i.Type, TypeQERID)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("QER ID IE too short")
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), nil
}

// NewQERCorrelationID builds a QER Correlation ID IE per TS 29.244 Rel-15
// §8.2.10 Figure 8.2.10-1: type=28, 4-byte unsigned. "dynamically assigned
// by the CP function... to correlate QERs used in these PFCP sessions" —
// this codebase does not yet correlate QERs across multiple PFCP sessions
// of the same APN (that requires the multi-PDN-connection-same-APN case,
// out of this phase's single-bearer-per-session scope), so this
// constructor exists for wire-format completeness/future use but is not
// called by internal/smf/dataplane in this phase.
func NewQERCorrelationID(id uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, id)
	return &IE{Type: TypeQERCorrelationID, Value: val}
}

// QERCorrelationIDValue decodes a QER Correlation ID IE.
func (i *IE) QERCorrelationIDValue() (uint32, error) {
	if i.Type != TypeQERCorrelationID {
		return 0, fmt.Errorf("IE type %d is not QER Correlation ID (%d)", i.Type, TypeQERCorrelationID)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("QER Correlation ID IE too short")
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), nil
}

// GateStatus holds a decoded Gate Status IE's UL/DL gate values (GateOpen
// or GateClosed).
type GateStatus struct {
	UL uint8
	DL uint8
}

// NewGateStatus builds a Gate Status IE per TS 29.244 Rel-15 §8.2.7 Figure
// 8.2.7-1: type=25, 1-byte value. Octet 5 bit layout (Table 8.2.7-1/
// 8.2.7-2 read together with the figure): bits 8-5 spare, bits 4-3 = UL
// Gate, bits 2-1 = DL Gate.
func NewGateStatus(g GateStatus) *IE {
	b := ((g.UL & 0x03) << 2) | (g.DL & 0x03)
	return &IE{Type: TypeGateStatus, Value: []byte{b}}
}

// GateStatusValue decodes a Gate Status IE.
func (i *IE) GateStatusValue() (GateStatus, error) {
	if i.Type != TypeGateStatus {
		return GateStatus{}, fmt.Errorf("IE type %d is not Gate Status (%d)", i.Type, TypeGateStatus)
	}
	if len(i.Value) < 1 {
		return GateStatus{}, fmt.Errorf("Gate Status IE too short")
	}
	return GateStatus{UL: (i.Value[0] >> 2) & 0x03, DL: i.Value[0] & 0x03}, nil
}

// BitRate holds a decoded MBR or GBR IE's UL/DL values in kbps (1 kbps =
// 1000 bps), per §8.2.8/§8.2.9's shared "encoded as kilobits per second...
// in binary value" rule.
type BitRate struct {
	UL uint64
	DL uint64
}

func marshalBitRate(t uint16, r BitRate) *IE {
	val := make([]byte, 10)
	putUint40(val[0:5], r.UL)
	putUint40(val[5:10], r.DL)
	return &IE{Type: t, Value: val}
}

func bitRateValue(i *IE, wantType uint16, name string) (BitRate, error) {
	if i.Type != wantType {
		return BitRate{}, fmt.Errorf("IE type %d is not %s (%d)", i.Type, name, wantType)
	}
	if len(i.Value) < 10 {
		return BitRate{}, fmt.Errorf("%s IE too short: %d bytes (need 10)", name, len(i.Value))
	}
	return BitRate{UL: getUint40(i.Value[0:5]), DL: getUint40(i.Value[5:10])}, nil
}

func putUint40(b []byte, v uint64) {
	b[0] = byte(v >> 32)
	b[1] = byte(v >> 24)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 8)
	b[4] = byte(v)
}

func getUint40(b []byte) uint64 {
	return uint64(b[0])<<32 | uint64(b[1])<<24 | uint64(b[2])<<16 | uint64(b[3])<<8 | uint64(b[4])
}

// NewMBR builds an MBR (Maximum Bitrate) IE per TS 29.244 Rel-15 §8.2.8
// Figure 8.2.8-1: type=26, 10-byte value = 5-byte UL MBR | 5-byte DL MBR,
// each kbps binary.
func NewMBR(r BitRate) *IE { return marshalBitRate(TypeMBR, r) }

// MBRValue decodes an MBR IE.
func (i *IE) MBRValue() (BitRate, error) { return bitRateValue(i, TypeMBR, "MBR") }

// NewGBR builds a GBR (Guaranteed Bitrate) IE per TS 29.244 Rel-15 §8.2.9
// Figure 8.2.9-1: type=27, same 10-byte UL/DL kbps shape as MBR.
func NewGBR(r BitRate) *IE { return marshalBitRate(TypeGBR, r) }

// GBRValue decodes a GBR IE.
func (i *IE) GBRValue() (BitRate, error) { return bitRateValue(i, TypeGBR, "GBR") }

// sdfFilterFlagFD/TTC/SPI/FL/BID are the SDF Filter IE's Octet 5 flag
// bits, per TS 29.244 Rel-15 §8.2.5: "Bit 1 – FD (Flow Description): If
// this bit is set to '1', then the Length of Flow Description and the
// Flow Description fields shall be present" / "Bit 2 – TTC ... Bit 3 –
// SPI ... Bit 4 – FL ... Bit 5 – BID (Bidirectional SDF Filter) ... Bit 6
// to 8: Spare, for future use and set to '0'."
const (
	sdfFilterFlagFD  uint8 = 0x01
	sdfFilterFlagTTC uint8 = 0x02
	sdfFilterFlagSPI uint8 = 0x04
	sdfFilterFlagFL  uint8 = 0x08
	sdfFilterFlagBID uint8 = 0x10
)

// SDFFilter is a PDI SDF Filter (TS 29.244 Rel-15 §8.2.5) carrying only a
// Flow Description. §8.2.5: "The Flow Description field, when present,
// shall be encoded as an OctetString as specified in clause 5.4.2 of 3GPP
// TS 29.212" — the IPFilterRule text "permit out <proto> from <remote>
// [ports] to assigned [ports]" (TS 29.212 §5.4.2: "Direction shall be
// keyword "out"", "The direction "out" indicates that the IPFilterRule
// "source" parameters correspond to the "remote" parameters in the packet
// filter and the IPFilterRule "destination" parameters correspond to the
// "local" (UE end) parameters"). §5.2.1A.2A: the same downlink-form Flow
// Description is used "regardless of whether the PDR is for matching
// uplink or downlink traffic"; the UP function swaps it for uplink.
//
// Zero values mean "any": Protocol 0 is "ip", an invalid Remote is "any",
// RemotePort 0 is any remote port and LocalPort 0 any local port. A
// non-zero *PortHigh makes the port a range (RemotePort-RemotePortHigh).
// Audit C-4 replaced this project's earlier 3-octet binary Flow
// Description, which was not the §8.2.5 encoding.
type SDFFilter struct {
	Protocol                   uint8
	Remote                     netip.Prefix
	RemotePort, RemotePortHigh uint16
	LocalPort, LocalPortHigh   uint16
}

// FlowDescription formats f as the TS 29.212 §5.4.2 IPFilterRule text.
func (f SDFFilter) FlowDescription() string {
	r := ipfilter.Rule{Action: ipfilter.Permit, Dir: ipfilter.Out, Proto: f.Protocol}
	if f.Remote.IsValid() {
		r.Src.Prefix = f.Remote
	} else {
		r.Src.Any = true
	}
	r.Src.Ports = portRange(f.RemotePort, f.RemotePortHigh)
	r.Dst.Assigned = true
	r.Dst.Ports = portRange(f.LocalPort, f.LocalPortHigh)
	return r.String()
}

func portRange(lo, hi uint16) []ipfilter.PortRange {
	if lo == 0 && hi == 0 {
		return nil
	}
	if hi < lo {
		hi = lo
	}
	return []ipfilter.PortRange{{Lo: lo, Hi: hi}}
}

// SDFFilterFromRule converts one TS 29.212 §5.4.2-shaped rule ("permit
// out", one port or range per side, local side "assigned" or "any") into
// an SDFFilter.
func SDFFilterFromRule(r ipfilter.Rule) (SDFFilter, error) {
	if r.Action != ipfilter.Permit || r.Dir != ipfilter.Out {
		return SDFFilter{}, fmt.Errorf("Flow Description must be \"permit out\" (TS 29.212 §5.4.2)")
	}
	if len(r.Src.Ports) > 1 || len(r.Dst.Ports) > 1 {
		return SDFFilter{}, fmt.Errorf("Flow Description port lists are not allowed: one port or range per side (TS 29.212 §5.4.2)")
	}
	if r.Dst.Prefix.IsValid() {
		// TS 29.212 §5.4.2: the destination is the UE end ("assigned").
		return SDFFilter{}, fmt.Errorf("Flow Description destination must be \"assigned\" or \"any\", not %s", r.Dst.Prefix)
	}
	f := SDFFilter{Protocol: r.Proto}
	if r.Src.Prefix.IsValid() {
		f.Remote = r.Src.Prefix
	}
	if len(r.Src.Ports) == 1 {
		f.RemotePort = r.Src.Ports[0].Lo
		if r.Src.Ports[0].Hi != r.Src.Ports[0].Lo {
			f.RemotePortHigh = r.Src.Ports[0].Hi
		}
	}
	if len(r.Dst.Ports) == 1 {
		f.LocalPort = r.Dst.Ports[0].Lo
		if r.Dst.Ports[0].Hi != r.Dst.Ports[0].Lo {
			f.LocalPortHigh = r.Dst.Ports[0].Hi
		}
	}
	return f, nil
}

// NewSDFFilter builds an SDF Filter IE per TS 29.244 Rel-15 §8.2.5 Figure
// 8.2.5-1: octet 5 flags (FD only), octet 6 spare, octets 7-8 Length of
// Flow Description, then the Flow Description.
func NewSDFFilter(f SDFFilter) *IE {
	fd := f.FlowDescription()
	v := []byte{sdfFilterFlagFD, 0, byte(len(fd) >> 8), byte(len(fd))}
	v = append(v, fd...)
	return &IE{Type: TypeSDFFilter, Value: v}
}

// SDFFilterValue decodes an SDF Filter IE. Only the Flow Description form
// is supported: TTC, SPI, FL and BID are rejected rather than ignored, so
// a filter is never applied wider than it was provisioned. This parses
// untrusted PFCP wire input (C20).
func (i *IE) SDFFilterValue() (SDFFilter, error) {
	if i.Type != TypeSDFFilter {
		return SDFFilter{}, fmt.Errorf("IE type %d is not SDF Filter (%d)", i.Type, TypeSDFFilter)
	}
	if len(i.Value) < 4 {
		return SDFFilter{}, fmt.Errorf("SDF Filter IE too short: %d octets", len(i.Value))
	}
	flags := i.Value[0]
	if flags&sdfFilterFlagFD == 0 {
		return SDFFilter{}, fmt.Errorf("SDF Filter: FD bit not set (only the Flow Description form is supported)")
	}
	if flags&(sdfFilterFlagTTC|sdfFilterFlagSPI|sdfFilterFlagFL|sdfFilterFlagBID) != 0 {
		return SDFFilter{}, fmt.Errorf("SDF Filter: TTC/SPI/FL/BID fields not supported (flags=%#02x)", flags)
	}
	fdLen := int(i.Value[2])<<8 | int(i.Value[3])
	fd := i.Value[4:]
	if len(fd) < fdLen {
		return SDFFilter{}, fmt.Errorf("SDF Filter: Flow Description truncated: declared %d, have %d", fdLen, len(fd))
	}
	r, err := ipfilter.Parse(string(fd[:fdLen]))
	if err != nil {
		return SDFFilter{}, fmt.Errorf("SDF Filter: %w", err)
	}
	return SDFFilterFromRule(r)
}

// HeaderTypeHTTP is TS 29.244 Rel-15 Table 8.2.67-1's Header Type value
// for HTTP — extracted via the document.xml byte-offset method: "Header
// Type Value (Decimal) HTTP 0 Spare, for future use. 1 to 31". This is the
// only Header Type this project's Stage F Phase 14 uses or accepts.
const HeaderTypeHTTP uint8 = 0

// HeaderEnrichment is a decoded Header Enrichment IE (Stage F Phase 14).
type HeaderEnrichment struct {
	HeaderType uint8
	Name       string
	Value      string
}

// NewHeaderEnrichment builds a Header Enrichment IE per TS 29.244 Rel-15
// §8.2.67 Figure 8.2.67-1, extracted via the document.xml byte-offset
// method (python-docx's table API does not surface this embedded figure,
// same class of gap as Phase 13's PAA/UE IP Address figures):
//
//	"1 to 2 Type = 98 (decimal) / 3 to 4 Length = n / 5 Spare Header Type /
//	 6 Length of Header Field Name / 7 to m Header Field Name / p Length
//	 of Header Field Value / (p+1) to q Header Field Value"
//
// Octet 5's low 5 bits carry Header Type (bits 8-6 spare, matching Table
// 8.2.67-1's single-octet enumeration domain of 0-31); Header Field
// Name/Value are each a 1-octet length prefix followed by the OctetString
// content — "For a HTTP Header Type, the contents of the Header Field Name
// and Header Field Value shall comply with the HTTP header field format
// (see clause 3.2 of IETF RFC 7230 [23])." name/value are not validated
// against RFC 7230's grammar here (the operator-configured header name and
// the SMF-resolved value, e.g. an MSISDN, are both trusted local/session
// data, not untrusted wire input at construction time — the untrusted-input
// side is HeaderEnrichmentValue's parser, below).
func NewHeaderEnrichment(headerType uint8, name, value string) *IE {
	v := make([]byte, 0, 2+len(name)+len(value))
	v = append(v, headerType&0x1F)
	v = append(v, byte(len(name)))
	v = append(v, name...)
	v = append(v, byte(len(value)))
	v = append(v, value...)
	return &IE{Type: TypeHeaderEnrichment, Value: v}
}

// HeaderEnrichmentValue decodes a Header Enrichment IE, per Figure
// 8.2.67-1's byte layout — this is the untrusted-input parsing path (the
// UPF decoding what a peer/CP function sent over PFCP), see
// FuzzParseIEs's seed corpus for coverage.
func (i *IE) HeaderEnrichmentValue() (HeaderEnrichment, error) {
	if i.Type != TypeHeaderEnrichment {
		return HeaderEnrichment{}, fmt.Errorf("IE type %d is not Header Enrichment (%d)", i.Type, TypeHeaderEnrichment)
	}
	v := i.Value
	if len(v) < 2 {
		return HeaderEnrichment{}, fmt.Errorf("Header Enrichment IE too short: %d bytes", len(v))
	}
	headerType := v[0] & 0x1F
	nameLen := int(v[1])
	v = v[2:]
	if len(v) < nameLen+1 {
		return HeaderEnrichment{}, fmt.Errorf("Header Enrichment IE: truncated Header Field Name (want %d bytes, have %d)", nameLen, len(v))
	}
	name := string(v[:nameLen])
	v = v[nameLen:]
	valueLen := int(v[0])
	v = v[1:]
	if len(v) < valueLen {
		return HeaderEnrichment{}, fmt.Errorf("Header Enrichment IE: truncated Header Field Value (want %d bytes, have %d)", valueLen, len(v))
	}
	return HeaderEnrichment{HeaderType: headerType, Name: name, Value: string(v[:valueLen])}, nil
}

// NewTransportLevelMarking builds a Transport Level Marking IE per TS
// 29.244 Rel-15 §8.2.12 Figure 8.2.12-1: type=30, 2-byte value. "The first
// octet shall contain the DSCP value in the IPv4 Type-of-Service or the
// IPv6 Traffic-Class field and the second octet shall contain the
// ToS/Traffic Class mask field, which shall be set to '0xFC'." dscp is the
// 6-bit DSCP value (0-63); this codebase always sends the full mask
// (0xFC), matching "the original ECN bits... are not changed" — this
// project's UP function never touches ECN.
func NewTransportLevelMarking(dscp uint8) *IE {
	return &IE{Type: TypeTransportLevelMarking, Value: []byte{(dscp & 0x3F) << 2, 0xFC}}
}

// TransportLevelMarkingValue decodes the DSCP value from a Transport Level
// Marking IE (ignores the mask octet — this codebase only ever sends/
// expects the fixed 0xFC mask per §8.2.12).
func (i *IE) TransportLevelMarkingValue() (uint8, error) {
	if i.Type != TypeTransportLevelMarking {
		return 0, fmt.Errorf("IE type %d is not Transport Level Marking (%d)", i.Type, TypeTransportLevelMarking)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Transport Level Marking IE too short")
	}
	return (i.Value[0] >> 2) & 0x3F, nil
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

// NewCreateQER builds a Create QER grouped IE per TS 29.244 Rel-15 Table
// 7.5.2.5-1, type=7 (Stage B Phase 7). M: QER ID, Gate Status. C: QER
// Correlation ID ("shall be present if the UP function is required to
// correlate the QERs of several PFCP sessions, for APN-AMBR enforcement of
// multiple UE's PDN connections to the same APN" — not used this phase,
// see NewQERCorrelationID's doc comment), MBR ("shall be present if an MBR
// enforcement action shall be applied... For EPC, this IE may be set to
// the value of: the APN-AMBR, for a QER that is referenced by all the PDRs
// of the non-GBR bearers of a PDN connection" — exactly this codebase's
// usage, see internal/smf/dataplane), GBR ("shall be present if a GBR has
// been authorized" — set for a dedicated GBR bearer's QER as of Stage B
// Phase 8, see internal/smf/dataplane's dedicated-bearer provisioning).
func NewCreateQER(children ...*IE) *IE { return newGrouped(TypeCreateQER, children...) }

// NewRemovePDR builds a Remove PDR grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.6-1, type=15 (Stage B Phase 8 — dedicated bearer removal). M: PDR
// ID — "this IE shall contain the PDR Rule which is requested to be
// removed" (Table 7.5.4.1-1's condition text for this IE within a Session
// Modification Request).
func NewRemovePDR(children ...*IE) *IE { return newGrouped(TypeRemovePDR, children...) }

// NewRemoveFAR builds a Remove FAR grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.7, type=16 (Stage B Phase 8). M: FAR ID.
func NewRemoveFAR(children ...*IE) *IE { return newGrouped(TypeRemoveFAR, children...) }

// NewRemoveQER builds a Remove QER grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.9, type=18 (Stage B Phase 8). M: QER ID.
func NewRemoveQER(children ...*IE) *IE { return newGrouped(TypeRemoveQER, children...) }

// NewUpdateQER builds an Update QER grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.5-1, type=14 (Stage C Phase 9b — RAR-driven default-bearer QoS
// re-provisioning). M: QER ID ("This IE shall uniquely identify the QER
// among all the QRs configured for that PFCP session"). C: Gate Status
// ("shall be present if the Gate Status needs to be modified"), Maximum
// Bitrate ("shall be present if an MBR enforcement action ... need[s] to
// be modified"), Guaranteed Bitrate (same pattern) — this codebase only
// ever sends the subset that actually changed, per the table's shared
// NOTE: "The IEs which do not need to be modified shall not be included
// in the Update QER IE."
func NewUpdateQER(children ...*IE) *IE { return newGrouped(TypeUpdateQER, children...) }

// TypeFailedRuleID — TS 29.244 Rel-15 Table 8.1.2-1: "114 | Failed Rule
// ID | Extendable / Clause 8.2.80 | p-4"; Figure 8.2.80-1 "Type = 114
// (decimal)".
const TypeFailedRuleID uint16 = 114

// Rule ID Type values — Table 8.2.80-1: "PDR | 0", "FAR | 1", "QER | 2",
// "URR | 3", "BAR | 4". Figure 8.2.80-1 octet 5 is "Spare | Rule ID Type",
// and "The Rule ID Type shall be encoded as a 5 bits binary integer".
const (
	RuleIDTypePDR uint8 = 0
	RuleIDTypeFAR uint8 = 1
	RuleIDTypeQER uint8 = 2
	RuleIDTypeURR uint8 = 3
	RuleIDTypeBAR uint8 = 4

	ruleIDTypeMask uint8 = 0x1F
)

// NewFailedRuleID builds a Failed Rule ID IE per TS 29.244 Rel-15 §8.2.80
// — "It shall identify the Rule which failed to be created or modified."
// Table 7.5.3.1-1/7.5.5.1-1: C, "This IE shall be included if the Cause IE
// indicates a rejection due to a rule creation or modification failure."
// The Rule ID value has the width of the rule's own ID IE ("The length and
// the value of the Rule ID value field shall be set as specified for the
// PDR ID, FAR ID, QER ID, URR ID and BAR ID IE types respectively"): PDR
// ID 2 octets (§8.2.36), FAR/QER/URR ID 4 octets (§8.2.74/§8.2.75/
// §8.2.54), BAR ID 1 octet (§8.2.57).
func NewFailedRuleID(ruleType uint8, id uint32) *IE {
	var val []byte
	switch ruleType {
	case RuleIDTypePDR:
		val = []byte{ruleType, byte(id >> 8), byte(id)}
	case RuleIDTypeBAR:
		val = []byte{ruleType, byte(id)}
	default:
		val = make([]byte, 5)
		val[0] = ruleType
		binary.BigEndian.PutUint32(val[1:], id)
	}
	return &IE{Type: TypeFailedRuleID, Value: val}
}

// FailedRuleIDValue decodes a Failed Rule ID IE into its Rule ID Type and
// Rule ID value.
func (i *IE) FailedRuleIDValue() (ruleType uint8, id uint32, err error) {
	if i.Type != TypeFailedRuleID {
		return 0, 0, fmt.Errorf("IE type %d is not Failed Rule ID (%d)", i.Type, TypeFailedRuleID)
	}
	if len(i.Value) < 1 {
		return 0, 0, fmt.Errorf("Failed Rule ID IE empty")
	}
	ruleType = i.Value[0] & ruleIDTypeMask
	v := i.Value[1:]
	switch ruleType {
	case RuleIDTypePDR:
		if len(v) < 2 {
			return 0, 0, fmt.Errorf("Failed Rule ID (PDR) too short: %d bytes", len(i.Value))
		}
		return ruleType, uint32(binary.BigEndian.Uint16(v)), nil
	case RuleIDTypeBAR:
		if len(v) < 1 {
			return 0, 0, fmt.Errorf("Failed Rule ID (BAR) too short: %d bytes", len(i.Value))
		}
		return ruleType, uint32(v[0]), nil
	default:
		if len(v) < 4 {
			return 0, 0, fmt.Errorf("Failed Rule ID too short: %d bytes", len(i.Value))
		}
		return ruleType, binary.BigEndian.Uint32(v), nil
	}
}
