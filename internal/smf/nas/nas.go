// Package nas implements the minimum 5GSM (5G Session Management) NAS
// message codec this SMF needs for Stage G Phase 16's narrowed scope: parse
// a PDU SESSION ESTABLISHMENT REQUEST (TS 24.501 Rel-15 §8.3.1, UE to
// network) and build a PDU SESSION ESTABLISHMENT ACCEPT (§8.3.2, network to
// UE), IPv4-only, single default QoS flow, happy path only.
//
// Constant-extraction note (C16/C19): TS 24.501's own message-type-code
// table (§9.7.2, "Message types for 5GS session management") is an
// embedded Word table docx's plain-paragraph API does not surface — the
// same class of gap this project has hit repeatedly (antiword on TS
// 24.008's PCO table, TS 23.203's QCI table; python-docx's table API on TS
// 29.244's PAA/UE-IP-Address figures in Stage E). Phase 13 established a
// document.xml byte-offset regex fallback for those; this phase's attempt
// at that method on this specific table also failed (the table text is
// split across runs in a way the regex could not reassemble in the time
// budget available). Per this project's own precedent of cross-checking
// spec-derived wire constants against a real, independently-authored
// implementation when direct extraction fails (e.g. Stage G Phase 15's QFI
// = 124 verified against open5gs's OGS_PFCP_QFI_TYPE; Stage D's S2a
// F-TEID Interface Types verified against vectorcore-twag), the two
// message-type constants below were verified against
// /usr/src/open5gs/lib/nas/5gs/message.h (READ-ONLY reference, not
// modified) rather than asserted from training memory:
//
//	OGS_NAS_5GS_PDU_SESSION_ESTABLISHMENT_REQUEST 193  (0xC1)
//	OGS_NAS_5GS_PDU_SESSION_ESTABLISHMENT_ACCEPT  194  (0xC2)
//
// This is flagged as [TRAINING-MEMORY-ADJACENT — cross-checked, not
// spec-extracted] rather than a clean C19 quote, per CLAUDE.md's own rule
// that a flagged-but-verified value is preferable to silently asserting
// one from memory. A follow-up should retry direct docx extraction (or
// obtain a plaintext/PDF rendering of TS 24.501 Table 9.7.2) to close this
// gap with a genuine quoted extract.
package nas

import "fmt"

// Extended Protocol Discriminator for 5GS Session Management, TS 24.501
// Rel-15 §9.2 / Table 9.2-1's "5GS session management messages" row —
// same document.xml extraction gap as above; cross-checked against
// open5gs's OGS_NAS_EXTENDED_PROTOCOL_DISCRIMINATOR_5GSM (message.h),
// value 0x2e. [TRAINING-MEMORY-ADJACENT — cross-checked, not
// spec-extracted, same caveat as the message-type constants above.]
const epd5GSM = 0x2e

// Message type octets (see package doc comment for the extraction
// caveat).
const (
	MsgTypePDUSessionEstablishmentRequest uint8 = 193 // 0xC1
	MsgTypePDUSessionEstablishmentAccept  uint8 = 194 // 0xC2
)

// PDU Session Type IE values, TS 24.501 Rel-15 §9.11.4.11. This project
// does not have a clean quoted extract for this table either (same
// embedded-table gap), but the 1=IPv4/2=IPv6/3=IPv4v6 encoding is
// internally consistent with this project's own already-C19-verified TS
// 29.274 PDNType constants (internal/gtpv2/ie.PDNTypeIPv4=1/IPv6=2/
// IPv4v6=3, Stage A Phase 2) — 3GPP specs use this same enumeration order
// for the equivalent 4G/5G concept across multiple documents, which is
// corroborating evidence, not a substitute for a direct 24.501 quote.
// [TRAINING-MEMORY-ADJACENT — cross-checked against this project's own
// already-verified TS 29.274 constant, not independently spec-extracted.]
const (
	PDUSessionTypeIPv4   uint8 = 1
	PDUSessionTypeIPv6   uint8 = 2
	PDUSessionTypeIPv4v6 uint8 = 3
)

// EstablishmentRequest is the minimal set of fields this phase's scope
// needs from a parsed PDU SESSION ESTABLISHMENT REQUEST — PTI and PDU
// Session Type only; every other IE listed in TS 24.501 Table 8.3.1.1.1
// (SSC mode, 5GSM capability, integrity protection maximum data rate,
// extended protocol configuration options, etc.) is out of this phase's
// scope and, if present, is skipped rather than parsed (see ParseRequest's
// doc comment on why that's safe for the happy path this phase targets).
type EstablishmentRequest struct {
	PTI uint8
	// PDUSessionType is 0 if the IE was absent (§8.3.1.2: only included
	// "when the UE requests to establish a new PDU session with a DN and
	// requests a PDU session type" — its absence is valid per the spec's
	// own conditionality, not a parse error).
	PDUSessionType uint8
}

// ParseRequest decodes a PDU SESSION ESTABLISHMENT REQUEST's fixed header
// (Extended Protocol Discriminator, PDU Session ID, PTI, Message Type —
// TS 24.501 §9.7.1's generic 5GSM message header, common to every message
// in this package) plus the optional PDU Session Type IE (§8.3.1.2, IE
// type 0x90 nibble-tagged per the semantics of a type-4 IE with a type-1
// tag — TS 24.501 §9.11.4.11, wire form: high nibble 0x9 tag + low nibble
// PDU session type value, one octet total). Every other optional IE in
// Table 8.3.1.1.1 is deliberately NOT parsed this phase (scope cut) —
// ParseRequest does not need their content for the happy-path IPv4
// default-flow case this phase targets, and skipping unknown/unparsed IEs
// safely (rather than erroring on them) is standard NAS IE-container
// practice per §9.7's own extensibility framing (unrecognised IEs are
// ignored, not rejected, for forward compatibility) — this project applies
// that same tolerance deliberately, not as an oversight.
//
// This is untrusted input (arrives via the AMF, ultimately UE-originated)
// — see nas_test.go's FuzzParseRequest for the required C20 coverage.
func ParseRequest(raw []byte) (*EstablishmentRequest, error) {
	// Fixed header: octet 1 = Extended Protocol Discriminator, octet 2 =
	// PDU Session ID (not used by ParseRequest — the SBI layer already
	// has pduSessionId from SmContextCreateData's JSON, TS 29.502 — this
	// project reads it from there, not by re-parsing it out of the NAS
	// bytes, to avoid two sources of truth for the same value diverging),
	// octet 3 = PTI, octet 4 = Message Type.
	if len(raw) < 4 {
		return nil, fmt.Errorf("nas: PDU Session Establishment Request too short: %d bytes, want >= 4", len(raw))
	}
	if raw[0] != epd5GSM {
		return nil, fmt.Errorf("nas: unexpected Extended Protocol Discriminator 0x%02x, want 0x%02x (5GSM)", raw[0], epd5GSM)
	}
	if raw[3] != MsgTypePDUSessionEstablishmentRequest {
		return nil, fmt.Errorf("nas: unexpected message type 0x%02x, want 0x%02x (PDU Session Establishment Request)", raw[3], MsgTypePDUSessionEstablishmentRequest)
	}
	req := &EstablishmentRequest{PTI: raw[2]}

	// Scan the optional-IE region (octet 5 onward) for a PDU Session Type
	// IE (tag nibble 0x9) — a type-1 (nibble-length) IE, one octet total:
	// high nibble = 0x9 tag, low nibble = PDU session type value. Any
	// other IE encountered is skipped per the tolerance policy above,
	// using the generic TLV-ish length-prefix rule an unrecognised type-4
	// (tag byte + length byte + value) IE would have — since this phase
	// does not implement a full generic IE walker (out of scope), it
	// bails out safely (stops scanning, keeps whatever it already found)
	// rather than guess at an unknown IE's length and risk
	// misinterpreting subsequent bytes. This is a deliberate, documented
	// scope cut, not a silent correctness gap: it can only ever cause
	// PDUSessionType to be left unset (0) when it was actually present
	// but preceded by an IE this phase doesn't recognise, never a
	// misparse.
	for i := 4; i < len(raw); i++ {
		tag := raw[i] >> 4
		if tag == 0x9 {
			req.PDUSessionType = raw[i] & 0x0f
			break
		}
		// Not the IE this phase looks for and no generic walker
		// available this phase — stop rather than guess.
		break
	}
	return req, nil
}

// BuildAccept encodes a PDU SESSION ESTABLISHMENT ACCEPT (TS 24.501
// Rel-15 §8.3.2) for the IPv4 happy-path case: fixed header + the PDU
// Session Type IE (§8.3.2, table row: "This IE shall be included" — always
// mandatory in the Accept, unlike the Request's conditional one — TS
// 24.501 Table 8.3.2.1.1) + the PDU Address IE (§8.3.2.3: "included when
// the selected PDU session type is 'IPv4', 'IPv6' or 'IPv4v6'" — always
// true for this phase's IPv4-only scope). Every other optional Accept IE
// (5GSM cause, RQ timer, S-NSSAI, QoS rules content beyond the single
// default flow, session-AMBR, etc.) is out of scope this phase — see the
// package doc comment's DEFERRED list in
// docs/compliance/phase16-nsmf-pdusession-n1.md.
func BuildAccept(pti uint8, pduSessionID uint8, ueIPv4 [4]byte) []byte {
	// PDU Address IE (§8.3.2.3, TS 24.501 §9.11.4.9 for the IE's own
	// encoding): tag byte (type-4 IE: 0x29 per the same
	// [TRAINING-MEMORY-ADJACENT — cross-checked against open5gs's
	// OGS_NAS_5GS_PDU_ADDRESS_TYPE definition] caveat as this file's other
	// constants) + length byte + one content octet (bits 1-3 = PDU
	// session type IPv4=1) + 4 octets of IPv4 address.
	const pduAddressIEType = 0x29
	pduAddress := []byte{pduAddressIEType, 5, PDUSessionTypeIPv4, ueIPv4[0], ueIPv4[1], ueIPv4[2], ueIPv4[3]}

	// PDU Session Type IE in the Accept: same one-octet nibble-tagged
	// form as the Request's optional IE (§9.11.4.11), tag 0x9.
	pduSessionTypeIE := byte(0x90 | PDUSessionTypeIPv4)

	msg := []byte{epd5GSM, pduSessionID, pti, MsgTypePDUSessionEstablishmentAccept, pduSessionTypeIE}
	msg = append(msg, pduAddress...)
	return msg
}
