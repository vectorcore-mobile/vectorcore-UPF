// session.go implements the GTPv2-C Information Elements needed for the
// S5/S8-C session lifecycle (Create/Modify/Delete Session), per TS 29.274
// Rel-15 §8. See docs/compliance/phase2-s5s8c-session-lifecycle.md for the
// full spec-review constant inventory with quoted extracts.
package ie

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// IE type values per TS 29.274 Rel-15 §8.1 Table 8.1-1. Each constant's
// clause citation is in docs/compliance/phase2-s5s8c-session-lifecycle.md.
const (
	TypeIMSI           uint8 = 1
	TypeCause          uint8 = 2
	TypeAPN            uint8 = 71
	TypeAMBR           uint8 = 72
	TypeEBI            uint8 = 73
	TypeMEI            uint8 = 75
	TypeMSISDN         uint8 = 76
	TypeIndication     uint8 = 77
	TypePCO            uint8 = 78
	TypePAA            uint8 = 79
	TypeBearerQoS      uint8 = 80
	TypeRATType        uint8 = 82
	TypeServingNetwork uint8 = 83
	TypeULI            uint8 = 86
	TypeFTEID          uint8 = 87
	TypeBearerContext  uint8 = 93
	TypeChargingID     uint8 = 94
	TypeChargingChars  uint8 = 95
	TypePDNType        uint8 = 99
	TypeUETimeZone     uint8 = 114
	TypeAPNRestriction uint8 = 127
	TypeSelectionMode  uint8 = 128

	// TypeBearerTFT per TS 29.274 Rel-15 §8.1 Table 8.1-1 (Stage B Phase
	// 8): "84 | EPS Bearer Level Traffic Flow Template (Bearer TFT) |
	// Variable Length / 8.19". §8.19 points to TS 24.008 §10.5.6.12 for the
	// TFT's own byte encoding — see internal/gtpv2/tft.
	TypeBearerTFT uint8 = 84
)

// Cause values per TS 29.274 Rel-15 §8.4 Table 8.4-1. Only the values this
// phase uses are defined; see the compliance doc for the full extracted
// table.
const (
	CauseRequestAccepted uint8 = 16
	CauseContextNotFound uint8 = 64
	// CauseInvalidLength (audit M-5): Table 8.4-1 "Rejection in a Response
	// / triggered message. See NOTE 1. | 67 | Invalid length" — TS 29.274
	// §7.7.3 (message length) and §7.7.7 (IE length).
	CauseInvalidLength                uint8 = 67
	CauseMandatoryIEIncorrect         uint8 = 69
	CauseMandatoryIEMissing           uint8 = 70
	CauseSystemFailure                uint8 = 72
	CauseMissingOrUnknownAPN          uint8 = 78
	CausePreferredPDNTypeNotSupported uint8 = 83
	CauseAllDynamicAddressesOccupied  uint8 = 84
	CauseRequestRejected              uint8 = 94
	// CauseUserAuthenticationFailed (Stage D Phase 11, S2b S6b-authorization
	// rejection) — TS 29.274 Rel-15 Cause value table (docs/specs/29274-f90.docx):
	// "92 | User authentication failed".
	CauseUserAuthenticationFailed uint8 = 92
	// Audit M-2 (access handover), Table 8.4-1: "4 | RAT changed from
	// 3GPP to Non-3GPP" and "10 | Access changed from Non-3GPP to 3GPP".
	// §7.2.9.2: a Delete Bearer Request "shall be sent on S5/S8 ... if the
	// message is caused by a handover ... from 3GPP to non-3GPP ... the
	// Cause value shall be set to "RAT changed from 3GPP to Non-3GPP"" and
	// "on the S2a/S2b interface if the message is caused by handover from
	// non-3GPP to 3GPP ... "Access changed from Non-3GPP to 3GPP"".
	CauseRATChangedFrom3GPPToNon3GPP    uint8 = 4
	CauseAccessChangedFromNon3GPPTo3GPP uint8 = 10
	// Audit H-1 (PDN connections released after the UPF lost them), Table
	// 8.4-1: "Request / Initial message | 8 | Reactivation Requested".
	CauseReactivationRequested uint8 = 8
	// Audit M-1 (Modify Bearer), Table 8.4-1: "Acceptance in a Response /
	// triggered message. See NOTE 1. | 17 | Request accepted partially",
	// "Rejection in a Response / triggered message. See NOTE 1. | 68 |
	// Service not supported" and "... | 109 | Invalid peer".
	CauseRequestAcceptedPartially uint8 = 17
	CauseServiceNotSupported      uint8 = 68
	CauseInvalidPeer              uint8 = 109
)

// IndicationHI is the Handover Indication flag of the Indication IE's
// first value octet — TS 29.274 Rel-15 Figure 8.12-1, octet 5: "DAF | DTF
// | HI | DFI | OI | ISRSI | ISRAI | SGWCI" (bits 8..1), so HI is bit 6;
// §8.12: "Bit 6 – HI (Handover Indication): If this bit is set to 1 over
// S11/S4 and S5/S8 interfaces, it shall indicate a UE handover attach.
// ... If this bit is set to 1 over GTP based S2b interface, it shall
// indicate a UE handover from 3GPP access to Untrusted Non-3GPP Access and
// UE requested IP address preservation." Octets 1-4 are the IE header, so
// octet 5 is Value[0].
const IndicationHI uint8 = 0x20

// RAT Type values — TS 29.274 Rel-15 Table 8.17-1 (Value (Decimal)).
const (
	RATTypeUTRAN   uint8 = 1 // "UTRAN | 1"
	RATTypeGERAN   uint8 = 2 // "GERAN | 2"
	RATTypeWLAN    uint8 = 3 // "WLAN | 3"
	RATTypeGAN     uint8 = 4 // "GAN | 4"
	RATTypeEUTRAN  uint8 = 6 // "EUTRAN (WB-E-UTRAN) | 6"
	RATTypeVirtual uint8 = 7 // "Virtual | 7"
	RATTypeNBIoT   uint8 = 8 // "EUTRAN-NB-IoT | 8"
)

// PDN Type values per TS 29.274 Rel-15 §8.34 Table 8.34-1 / Table 8.14-1.
const (
	PDNTypeIPv4   uint8 = 1
	PDNTypeIPv6   uint8 = 2
	PDNTypeIPv4v6 uint8 = 3
	PDNTypeNonIP  uint8 = 4
)

// F-TEID Interface Type values per TS 29.274 Rel-15 §8.22 (bullet list).
// Only the S5/S8 and S2b values this project uses are defined.
const (
	IFTypeS5S8USGW uint8 = 4
	IFTypeS5S8UPGW uint8 = 5
	IFTypeS5S8CSGW uint8 = 6
	IFTypeS5S8CPGW uint8 = 7

	// S2b values (Stage D Phase 11) — quoted extract, TS 29.274 Rel-15
	// §8.22's numbered list (docs/specs/29274-f90.docx, paragraphs
	// 2563-2566):
	//   "30: S2b ePDG GTP-C interface"
	//   "31: S2b-U ePDG GTP-U interface"
	//   "32: S2b PGW GTP-C interface"
	//   "33: S2b-U PGW GTP-U interface"
	// Independently confirmed against a real S2b peer's own wire
	// construction (/usr/src/vectorcore-ePDG/internal/s2b/codec.go,
	// read-only reference — see CLAUDE.md's INTEROP AUTHORITY), which
	// uses these exact numeric values.
	IFTypeS2BePDGGTPC uint8 = 30
	IFTypeS2BePDGGTPU uint8 = 31
	IFTypeS2BPGWGTPC  uint8 = 32
	IFTypeS2BPGWGTPU  uint8 = 33

	// S2a values (Stage D Phase 12) — quoted extract, TS 29.274 Rel-15
	// §8.22's numbered list (docs/specs/29274-f90.docx, paragraphs
	// 2567-2570, immediately following S2b's 2563-2566 above):
	//   "34: S2a TWAN GTP-U interface"
	//   "35: S2a TWAN GTP-C interface"
	//   "36: S2a PGW GTP-C interface"
	//   "37: S2a PGW GTP-U interface"
	// Independently confirmed against a real S2a peer's own wire
	// construction (/usr/src/vectorcore-twag/internal/gtp/gtpv2_ie.go,
	// read-only reference — see CLAUDE.md's INTEROP AUTHORITY: its
	// ifaceS2aTWANGTPU/GTPC/PGWGTPC/PGWGTPU constants use these exact
	// numeric values, 34-37).
	IFTypeS2ATWANGTPU uint8 = 34
	IFTypeS2ATWANGTPC uint8 = 35
	IFTypeS2APGWGTPC  uint8 = 36
	IFTypeS2APGWGTPU  uint8 = 37
)

// FindAll returns all IEs with the given type.
func FindAll(ies []*IE, typ uint8) []*IE {
	var out []*IE
	for _, i := range ies {
		if i.Type == typ {
			out = append(out, i)
		}
	}
	return out
}

// ── Constructors ────────────────────────────────────────────────────────

func NewIMSI(imsi string) *IE { return &IE{Type: TypeIMSI, Value: encodeTBCD(imsi)} }

func NewMSISDN(msisdn string) *IE { return &IE{Type: TypeMSISDN, Value: encodeE164(msisdn)} }

func NewMEI(mei string) *IE { return &IE{Type: TypeMEI, Value: encodeTBCD(mei)} }

// NewCause creates a Cause IE per TS 29.274 Rel-15 §8.4 Figure 8.4-1: octet
// 5 = cause value, octet 6 bit0(LSB)=CS, bit1=BCE, bit2=PCE. offendingIE
// nil produces the 6-octet (n=2) form; non-nil produces the 10-octet
// (n=6) form.
func NewCause(cause, pce, bce, cs uint8, offendingIE *IE) *IE {
	flags := (cs & 1) | ((bce & 1) << 1) | ((pce & 1) << 2)
	v := []byte{cause, flags}
	if offendingIE != nil {
		v = append(v, offendingIE.Type, 0, 0, offendingIE.Instance&0x0F)
	}
	return &IE{Type: TypeCause, Value: v}
}

func NewAPN(apn string) *IE { return &IE{Type: TypeAPN, Value: encodeAPN(apn)} }

// NewPDNType creates a PDN Type IE per TS 29.274 Rel-15 §8.34 Figure
// 8.34-1: octet 5 bits 3-2-1 = PDN Type value, bits 8-4 spare.
func NewPDNType(pdnType uint8) *IE { return &IE{Type: TypePDNType, Value: []byte{pdnType & 0x07}} }

func NewEBI(ebi uint8) *IE { return &IE{Type: TypeEBI, Value: []byte{ebi & 0x0F}} }

// NewEBIInstance is NewEBI at a given instance — for messages that carry
// EBI IEs with distinct meanings by instance, e.g. Delete Bearer Request
// (Table 7.2.9.2-1: Linked EPS Bearer ID instance 0, EPS Bearer IDs
// instance 1).
func NewEBIInstance(ebi, instance uint8) *IE {
	e := NewEBI(ebi)
	e.Instance = instance
	return e
}

// NewFTEID creates an F-TEID IE per TS 29.274 Rel-15 §8.22.
//
// Wire layout: Value[0] = V4(bit8=0x80)|V6(bit7=0x40)|InterfaceType(bits6-1);
// Value[1-4] = TEID (big-endian); Value[5-8] = IPv4 (present only when V4=1).
func NewFTEID(instance, ifType uint8, teid uint32, v4 netip.Addr) *IE {
	flags := ifType & 0x3F
	if v4.IsValid() {
		flags |= 0x80
	}
	v := make([]byte, 5)
	v[0] = flags
	binary.BigEndian.PutUint32(v[1:5], teid)
	if v4.IsValid() {
		ip4 := v4.As4()
		v = append(v, ip4[:]...)
	}
	return &IE{Type: TypeFTEID, Instance: instance, Value: v}
}

// ipv6PrefixLengthFixed64 is TS 29.274 Rel-15 §8.14's own NOTE on Figure
// 8.14-1: "The Prefix Length within PAA IE has a fixed value of /64." This
// project never allocates any other prefix length (Stage E, Phase 13) —
// see internal/smf/ippool.Pool6.
const ipv6PrefixLengthFixed64 = 64

// NewPAA creates a PAA IE for IPv4 per TS 29.274 Rel-15 §8.14 Figure
// 8.14-1 / Table 8.14-1. Kept for IPv4-only callers; see NewPAAIPv6/
// NewPAAIPv4v6 for the other two PDN types this project now supports
// (Stage E Phase 13).
func NewPAA(pdnType uint8, v4 netip.Addr) *IE {
	v := []byte{pdnType & 0x07}
	if pdnType == PDNTypeIPv4 && v4.IsValid() {
		ip4 := v4.As4()
		v = append(v, ip4[:]...)
	}
	return &IE{Type: TypePAA, Value: v}
}

// NewPAAIPv6 creates a PAA IE for PDN type IPv6, per Table 8.14-1's own
// quoted text: "If PDN type value indicates IPv6, octet 6 contains the
// IPv6 Prefix Length. Octets 7 through 22 contain an IPv6 Prefix and
// Interface Identifier." prefix must be exactly a /64 (this project never
// allocates any other length — see ipv6PrefixLengthFixed64); the low 64
// bits (Interface Identifier) are zero-filled here, since at Create
// Session time the UE has not yet chosen one via SLAAC — the UP function
// is told (per §8.2.62's own note, reused for PFCP) to use only the
// prefix part.
func NewPAAIPv6(prefix netip.Prefix) *IE {
	v := []byte{PDNTypeIPv6, ipv6PrefixLengthFixed64}
	addr16 := prefix.Addr().As16()
	v = append(v, addr16[:]...)
	return &IE{Type: TypePAA, Value: v}
}

// NewPAAIPv4v6 creates a PAA IE for PDN type IPv4v6, per Table 8.14-1's
// own quoted text: "If PDN type value indicates IPv4v6, octet 6 contains
// the IPv6 Prefix Length. Octets 7 through 22 contain an IPv6 Prefix and
// Interface Identifier... Octets 23 through 26 contain an IPv4 address" —
// IPv6 first, then IPv4 (the reverse field order from PFCP's UE IP
// Address IE, TS 29.244 §8.2.62 — verified independently, not assumed
// symmetric).
func NewPAAIPv4v6(v6Prefix netip.Prefix, v4 netip.Addr) *IE {
	v := []byte{PDNTypeIPv4v6, ipv6PrefixLengthFixed64}
	addr16 := v6Prefix.Addr().As16()
	v = append(v, addr16[:]...)
	ip4 := v4.As4()
	v = append(v, ip4[:]...)
	return &IE{Type: TypePAA, Value: v}
}

// NewAMBR creates an AMBR IE per TS 29.274 Rel-15 §8.7 Figure 8.7-1:
// octets 5-8 = uplink (big-endian kbps), octets 9-12 = downlink.
func NewAMBR(uplinkKbps, downlinkKbps uint32) *IE {
	v := make([]byte, 8)
	binary.BigEndian.PutUint32(v[0:4], uplinkKbps)
	binary.BigEndian.PutUint32(v[4:8], downlinkKbps)
	return &IE{Type: TypeAMBR, Value: v}
}

// NewBearerQoS creates a Bearer QoS IE per TS 29.274 Rel-15 §8.15 Figure
// 8.15-1. Octet 5: bit7(0x40)=PCI, bits6-3(0x3C)=PL, bit1(0x01)=PVI, per
// the spec's bit numbering (bit8=MSB..bit1=LSB): "Bit 1 - PVI", "Bits 3 to
// 6 - PL", "Bit 7 - PCI". Octet 6 = QCI. Octets 7-26: MBR-UL, MBR-DL,
// GBR-UL, GBR-DL, each a 5-octet (40-bit) big-endian kbps value.
func NewBearerQoS(pci, pl, pvi, qci uint8, mbrUL, mbrDL, gbrUL, gbrDL uint64) *IE {
	v := make([]byte, 22)
	v[0] = ((pci & 1) << 6) | ((pl & 0x0F) << 2) | (pvi & 1)
	v[1] = qci
	putUint40(v[2:7], mbrUL)
	putUint40(v[7:12], mbrDL)
	putUint40(v[12:17], gbrUL)
	putUint40(v[17:22], gbrDL)
	return &IE{Type: TypeBearerQoS, Value: v}
}

// NewBearerContext creates a grouped Bearer Context IE per TS 29.274
// Rel-15 §8.28 Table 8.28-1 (IE Type = 93).
func NewBearerContext(instance uint8, children ...*IE) *IE {
	var body []byte
	for _, child := range children {
		body = append(body, child.Marshal()...)
	}
	return &IE{Type: TypeBearerContext, Instance: instance, Value: body}
}

// NewChargingID creates a Charging Id IE per TS 29.274 Rel-15 §8.29 Figure
// 8.29-1: octets 5-8 = 32-bit charging ID value, big-endian.
func NewChargingID(id uint32) *IE {
	v := make([]byte, 4)
	binary.BigEndian.PutUint32(v, id)
	return &IE{Type: TypeChargingID, Value: v}
}

// NewSelectionMode creates a Selection Mode IE per TS 29.274 Rel-15 §8.58
// Figure 8.58-1 / Table 8.58-1: 2-bit value in octet 5 bits 2-1.
func NewSelectionMode(mode uint8) *IE {
	return &IE{Type: TypeSelectionMode, Value: []byte{mode & 0x03}}
}

func NewRATType(ratType uint8) *IE { return &IE{Type: TypeRATType, Value: []byte{ratType}} }

// NewAPNRestriction creates an APN Restriction IE per TS 29.274 Rel-15
// §8.57 Figure 8.57-1: octet 5 = the full Restriction Type value (0-4 per
// Table 8.57-1), no bit masking.
func NewAPNRestriction(value uint8) *IE { return &IE{Type: TypeAPNRestriction, Value: []byte{value}} }

// NewBearerTFT wraps an already-encoded TFT (see internal/gtpv2/tft) in
// the GTPv2-C Bearer TFT IE per TS 29.274 Rel-15 §8.19: the IE's value is
// the TS 24.008 §10.5.6.12-encoded TFT content verbatim, same
// wrap-only-no-extra-framing pattern as NewPCO below.
func NewBearerTFT(tftBytes []byte) *IE { return &IE{Type: TypeBearerTFT, Value: tftBytes} }

// BearerTFTValue returns the raw TFT bytes (see internal/gtpv2/tft for
// parsing them) per TS 29.274 Rel-15 §8.19.
func (i *IE) BearerTFTValue() ([]byte, error) {
	if i.Type != TypeBearerTFT {
		return nil, fmt.Errorf("IE type %d is not Bearer TFT", i.Type)
	}
	return i.Value, nil
}

// NewPCO wraps a PCO container's already-encoded bytes (see
// internal/gtpv2/pco) in the GTPv2-C PCO IE per TS 29.274 Rel-15 §8.13:
// "The sending entity copies the value part of the PCO into the Value
// field of the PCO IE." No further framing is added here.
func NewPCO(containerBytes []byte) *IE { return &IE{Type: TypePCO, Value: containerBytes} }

// ── Decoders ────────────────────────────────────────────────────────────

// PCOValue returns the raw PCO container bytes (see internal/gtpv2/pco for
// parsing them) per TS 29.274 Rel-15 §8.13.
func (i *IE) PCOValue() ([]byte, error) {
	if i.Type != TypePCO {
		return nil, fmt.Errorf("IE type %d is not PCO", i.Type)
	}
	return i.Value, nil
}

// IMSIValue decodes an IMSI IE and rejects a value TS 29.274 §8.3 does not
// allow (audit M-5: a semantically invalid mandatory IE is "Mandatory IE
// incorrect", §7.7.8): "encoded as TBCD digits, i.e. digits from 0 through
// 9 are encoded "0000" to "1001". When there is an odd number of digits,
// bits 8 to 5 of the last octet are encoded with the filler "1111". The
// maximum number of digits is 15."
func (i *IE) IMSIValue() (string, error) {
	if i.Type != TypeIMSI {
		return "", fmt.Errorf("IE type %d is not IMSI", i.Type)
	}
	if len(i.Value) == 0 {
		return "", fmt.Errorf("IMSI has no digits")
	}
	for n, v := range i.Value {
		lo, hi := v&0x0F, v>>4
		last := n == len(i.Value)-1
		if lo > 9 || (hi > 9 && !(last && hi == 0x0F)) {
			return "", fmt.Errorf("IMSI octet %d (%#02x) is not TBCD digits (§8.3)", n+1, v)
		}
	}
	digits := decodeTBCD(i.Value)
	if len(digits) > 15 {
		return "", fmt.Errorf("IMSI has %d digits, more than 15 (§8.3)", len(digits))
	}
	return digits, nil
}

func (i *IE) MSISDNValue() (string, error) {
	if i.Type != TypeMSISDN {
		return "", fmt.Errorf("IE type %d is not MSISDN", i.Type)
	}
	return decodeE164(i.Value), nil
}

func (i *IE) MEIValue() (string, error) {
	if i.Type != TypeMEI {
		return "", fmt.Errorf("IE type %d is not MEI", i.Type)
	}
	return decodeTBCD(i.Value), nil
}

func (i *IE) CauseValue() (uint8, error) {
	if i.Type != TypeCause {
		return 0, fmt.Errorf("IE type %d is not Cause", i.Type)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Cause IE too short")
	}
	return i.Value[0], nil
}

// APNValue decodes an APN IE and rejects a value whose label structure is
// broken (audit M-5, §7.7.8 "Mandatory IE incorrect"). TS 24.008
// §10.5.6.1: "The Access point name is a label or a fully qualified domain
// name according to DNS naming conventions", in an IE "with a minimum
// length of 3 octets and a maximum length of 102 octets" (a value of 1 to
// 100 octets). RFC 1035 §3.1 (DNS): "Each label is represented as a one
// octet length field followed by that number of octets ... The high order
// two bits of every length octet must be zero, and the remaining six bits
// of the length field limit the label to 63 octets or less." An empty
// label is accepted only as the very last octet (the root label). The
// characters inside labels are not checked: their rules are in TS 23.003
// §9.1, which could not be obtained (see
// docs/compliance/m4-m5-response-path-fixes.md).
func (i *IE) APNValue() (string, error) {
	if i.Type != TypeAPN {
		return "", fmt.Errorf("IE type %d is not APN", i.Type)
	}
	b := i.Value
	if len(b) < 1 || len(b) > 100 {
		return "", fmt.Errorf("APN value of %d octets, want 1 to 100 (TS 24.008 §10.5.6.1)", len(b))
	}
	for n := 0; n < len(b); {
		l := int(b[n])
		switch {
		case l&0xC0 != 0:
			return "", fmt.Errorf("APN label length octet %#02x has its high bits set (RFC 1035 §3.1)", b[n])
		case l == 0 && n != len(b)-1:
			return "", fmt.Errorf("APN has an empty label before its end")
		case n+1+l > len(b):
			return "", fmt.Errorf("APN label of %d octets runs past the value", l)
		}
		n += 1 + l
	}
	return decodeAPN(b), nil
}

func (i *IE) PDNTypeValue() (uint8, error) {
	if i.Type != TypePDNType {
		return 0, fmt.Errorf("IE type %d is not PDN Type", i.Type)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("PDN Type IE too short")
	}
	return i.Value[0] & 0x07, nil
}

func (i *IE) EBIValue() (uint8, error) {
	if i.Type != TypeEBI {
		return 0, fmt.Errorf("IE type %d is not EBI", i.Type)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("EBI IE too short")
	}
	return i.Value[0] & 0x0F, nil
}

// FTEID decodes an F-TEID IE per TS 29.274 Rel-15 §8.22.
type FTEID struct {
	IntfType uint8
	TEID     uint32
	IPv4     netip.Addr
}

func (i *IE) FTEIDValue() (FTEID, error) {
	if i.Type != TypeFTEID {
		return FTEID{}, fmt.Errorf("IE type %d is not F-TEID", i.Type)
	}
	if len(i.Value) < 5 {
		return FTEID{}, fmt.Errorf("F-TEID IE too short: %d bytes", len(i.Value))
	}
	flags := i.Value[0]
	f := FTEID{IntfType: flags & 0x3F, TEID: binary.BigEndian.Uint32(i.Value[1:5])}
	if flags&0x80 != 0 {
		if len(i.Value) < 9 {
			return FTEID{}, fmt.Errorf("F-TEID IE with V4=1 too short: %d value bytes (need 9)", len(i.Value))
		}
		f.IPv4 = netip.AddrFrom4([4]byte(i.Value[5:9]))
	}
	return f, nil
}

// PAA decodes the PAA IE. IPv6 (when present) is the full 16-byte
// prefix+IID field Table 8.14-1 carries — this project always sets the
// IID to zero and the prefix length to /64 on encode (see NewPAAIPv6/
// NewPAAIPv4v6), but a peer's own encoding is decoded verbatim.
type PAA struct {
	PDNType        uint8
	IPv4           netip.Addr
	IPv6           netip.Addr // full prefix+IID field; only the prefix part is meaningful per §8.2.62's UE IP Address note, reused here
	IPv6PrefixBits uint8
}

func (i *IE) PAAValue() (PAA, error) {
	if i.Type != TypePAA {
		return PAA{}, fmt.Errorf("IE type %d is not PAA", i.Type)
	}
	if len(i.Value) < 1 {
		return PAA{}, fmt.Errorf("PAA IE too short")
	}
	p := PAA{PDNType: i.Value[0] & 0x07}
	switch p.PDNType {
	case PDNTypeIPv4:
		if len(i.Value) < 5 {
			return PAA{}, fmt.Errorf("PAA IE with IPv4 PDN type too short: %d value bytes (need 5)", len(i.Value))
		}
		p.IPv4 = netip.AddrFrom4([4]byte(i.Value[1:5]))
	case PDNTypeIPv6:
		// Table 8.14-1: octet 6 = IPv6 Prefix Length, octets 7-22 = IPv6
		// Prefix and Interface Identifier (16 bytes) — value[1] then
		// value[2:18].
		if len(i.Value) < 18 {
			return PAA{}, fmt.Errorf("PAA IE with IPv6 PDN type too short: %d value bytes (need 18)", len(i.Value))
		}
		p.IPv6PrefixBits = i.Value[1]
		p.IPv6 = netip.AddrFrom16([16]byte(i.Value[2:18]))
	case PDNTypeIPv4v6:
		// Table 8.14-1: octet 6 = IPv6 Prefix Length, octets 7-22 = IPv6
		// Prefix+IID, octets 23-26 = IPv4 address — IPv6 before IPv4.
		if len(i.Value) < 22 {
			return PAA{}, fmt.Errorf("PAA IE with IPv4v6 PDN type too short: %d value bytes (need 22)", len(i.Value))
		}
		p.IPv6PrefixBits = i.Value[1]
		p.IPv6 = netip.AddrFrom16([16]byte(i.Value[2:18]))
		p.IPv4 = netip.AddrFrom4([4]byte(i.Value[18:22]))
	}
	return p, nil
}

// BearerQoS decodes the Bearer QoS IE per TS 29.274 Rel-15 §8.15.
type BearerQoS struct {
	PCI, PVI     uint8 // 0 or 1
	PL           uint8 // 4-bit priority level
	QCI          uint8
	MBRUL, MBRDL uint64
	GBRUL, GBRDL uint64
}

func (i *IE) BearerQoSValue() (BearerQoS, error) {
	if i.Type != TypeBearerQoS {
		return BearerQoS{}, fmt.Errorf("IE type %d is not Bearer QoS", i.Type)
	}
	if len(i.Value) < 22 {
		return BearerQoS{}, fmt.Errorf("Bearer QoS IE too short: %d bytes (need 22)", len(i.Value))
	}
	q := BearerQoS{
		PCI: (i.Value[0] >> 6) & 1,
		PL:  (i.Value[0] >> 2) & 0x0F,
		PVI: i.Value[0] & 1,
		QCI: i.Value[1],
	}
	q.MBRUL = getUint40(i.Value[2:7])
	q.MBRDL = getUint40(i.Value[7:12])
	q.GBRUL = getUint40(i.Value[12:17])
	q.GBRDL = getUint40(i.Value[17:22])
	return q, nil
}

func (i *IE) AMBRValue() (uplinkKbps, downlinkKbps uint32, err error) {
	if i.Type != TypeAMBR {
		return 0, 0, fmt.Errorf("IE type %d is not AMBR", i.Type)
	}
	if len(i.Value) < 8 {
		return 0, 0, fmt.Errorf("AMBR IE too short: %d bytes (need 8)", len(i.Value))
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), binary.BigEndian.Uint32(i.Value[4:8]), nil
}

func (i *IE) ChargingIDValue() (uint32, error) {
	if i.Type != TypeChargingID {
		return 0, fmt.Errorf("IE type %d is not Charging ID", i.Type)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("Charging ID IE too short")
	}
	return binary.BigEndian.Uint32(i.Value[0:4]), nil
}

func (i *IE) SelectionModeValue() (uint8, error) {
	if i.Type != TypeSelectionMode {
		return 0, fmt.Errorf("IE type %d is not Selection Mode", i.Type)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("Selection Mode IE too short")
	}
	return i.Value[0] & 0x03, nil
}

func (i *IE) RATTypeValue() (uint8, error) {
	if i.Type != TypeRATType {
		return 0, fmt.Errorf("IE type %d is not RAT Type", i.Type)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("RAT Type IE too short")
	}
	return i.Value[0], nil
}

// IndicationHIValue reports whether an Indication IE has the HI flag set
// (see IndicationHI). A nil IE is "not set": §8.12 "The receiver shall
// consider the value of the applicable flags as "0", if the Indication IE
// is applicable for the message but not included in the message by the
// sender."
func (i *IE) IndicationHIValue() (bool, error) {
	if i == nil {
		return false, nil
	}
	if i.Type != TypeIndication {
		return false, fmt.Errorf("IE type %d is not Indication", i.Type)
	}
	if len(i.Value) < 1 {
		return false, fmt.Errorf("Indication IE too short")
	}
	return i.Value[0]&IndicationHI != 0, nil
}

// ChildIEs parses a grouped IE's value into child IEs (e.g. Bearer Context).
func (i *IE) ChildIEs() ([]*IE, error) {
	return ParseIEs(i.Value)
}

// ── Encoding helpers ───────────────────────────────────────────────────
//
// TBCD/E.164/APN-label encoding is a fixed, well-known 3GPP encoding
// (TS 23.003 §9.1 for APN; TBCD digit packing is used identically across
// every 3GPP spec, including this one's own IMSI/MSISDN/MEI IE
// definitions). Structurally reused from vectorcore-sgw's already
// spec-verified internal/gtpv2/ie encodeTBCD/encodeAPN implementation
// (same algorithm, independently re-typed here rather than copy-pasted,
// per the same reasoning Phase 1 applied to the recovery-counter
// persistence pattern: reusing a proven encoding of a spec requirement
// that has no numeric constant of its own to mis-cite).

func encodeTBCD(digits string) []byte {
	out := make([]byte, (len(digits)+1)/2)
	for i, c := range digits {
		d := byte(c - '0')
		if i%2 == 0 {
			out[i/2] = d
		} else {
			out[i/2] |= d << 4
		}
	}
	if len(digits)%2 != 0 {
		out[len(out)-1] |= 0xF0
	}
	return out
}

func decodeTBCD(b []byte) string {
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		lo := v & 0x0F
		hi := (v >> 4) & 0x0F
		out = append(out, '0'+lo)
		if hi != 0x0F {
			out = append(out, '0'+hi)
		}
	}
	return string(out)
}

func encodeE164(num string) []byte {
	if len(num) > 0 && num[0] == '+' {
		num = num[1:]
	}
	return encodeTBCD(num)
}

func decodeE164(b []byte) string {
	return decodeTBCD(b)
}

func encodeAPN(apn string) []byte {
	if apn == "" {
		return []byte{0}
	}
	var out []byte
	start := 0
	for i := 0; i <= len(apn); i++ {
		if i == len(apn) || apn[i] == '.' {
			label := apn[start:i]
			out = append(out, byte(len(label)))
			out = append(out, []byte(label)...)
			start = i + 1
		}
	}
	return out
}

func decodeAPN(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var out []byte
	i := 0
	for i < len(b) {
		n := int(b[i])
		i++
		if n == 0 || i+n > len(b) {
			break // the root label, or a truncated label
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, b[i:i+n]...)
		i += n
	}
	return string(out)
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
