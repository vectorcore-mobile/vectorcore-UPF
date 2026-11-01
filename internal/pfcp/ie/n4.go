// Package ie: N4-specific IEs, Stage G Phase 15 — the 5G Core reference
// point between the SMF and UPF. TS 29.244 Rel-15 §5.1's own words: "The
// prefix PFCP in message and procedure names is used to indicate that
// messages and procedures are common and used on Sx and N4 reference
// point" — verified this phase by reading every PFCP message-level clause
// (§7.5.2 Session Establishment through §7.5.6 Session Report): all of
// them state they run "over the Sxa, Sxb, Sxc and N4 interface"
// identically. The PFCP message set, and the vast majority of its IEs
// (F-SEID, PDR, FAR, QER, URR, SDF Filter, ...) are therefore already
// shared, unmodified, between this project's existing Sxb implementation
// and N4 — no parallel N4 package, per this project's own architectural
// commitment (CLAUDE.md's CONVERGED ARCHITECTURE section). QFI is the one
// genuinely 5G-specific wire IE this phase adds: it does not exist in the
// 4G/EPC model (which marks QoS per-bearer via QCI on the GTP-U tunnel
// itself), because 5G marks QoS per-packet via a QoS Flow Identifier,
// independent of which N4-u/GTP-U tunnel carries it — see TS 29.244
// §5.2.1's own text: "For 5GC, the mapping of DL traffic to QoS flows is
// achieved by configuring QERs with QFI(s) for the QoS flow marking" and
// "For 5GC, uplink QoS flow binding verification ... is achieved by
// configuring Packet Detection Information in uplink PDRs containing the
// [QFI]". See docs/compliance/phase15-n4-convergence.md for the full
// spec-review extract trail.
//
// Scope cut (deliberate, documented, not silent): Reflective QoS
// Indicator (RQI, TS 29.244 §8.2.27/TS 38.415 §5.5.3.4) — a related
// 5G-specific downlink QoS mechanism referenced alongside QFI in the same
// spec clauses — is not implemented this phase. It is a genuinely
// separate feature (UE-side reflective QoS activation, not QoS Flow
// identification/marking itself) and is deferred to whichever future
// phase actually builds the N1/N2 access front-end that would drive it.
package ie

import "fmt"

// TypeQFI is the QFI IE type code per TS 29.244 Rel-15 Table 8.1.2-1,
// extracted via the document.xml byte-offset method (python-docx's table
// API does not surface this embedded table, same class of gap as PAA/
// Header Enrichment in earlier phases):
//
//	"124 | QFI | Extendable / Clause 8.2.89 | m-4"
const TypeQFI uint16 = 124

// qfiMask is TS 38.415 Rel-15 V15.3.0 §5.5.3.3's own stated field width,
// freshly sourced this phase (docs/specs/38415-f30.doc, antiword) because
// TS 29.244 §8.2.89 itself only says "The QFI value shall be encoded as
// binary integer value, as specified in clause 5.5.3.3 of 3GPP TS
// 38.415" — the actual bit width lives in that referenced spec, not
// 29.244, so it had to be sourced and quoted separately per C19 rather
// than assumed:
//
//	"Value range: {0..2^6-1}." / "Field length: 6 bits."
//
// Encoded in the low 6 bits of the IE's single value octet (octet 5),
// matching this project's existing single-octet small-value IEs (e.g.
// Gate Status) — TS 29.244's Figure 8.2.89-1 itself is an embedded
// figure with no bit-layout table text python-docx surfaces beyond the
// clause text above; the low-6-bits-of-octet-5 placement is the standard
// PFCP octet convention every other IE in this package follows, not an
// independently-sourced fact — flagged here rather than silently assumed
// to be spec-verified at the bit-position level.
const qfiMask = 0x3F

// NewQFI builds a QFI IE per TS 29.244 Rel-15 §8.2.89 / TS 38.415 Rel-15
// §5.5.3.3. qfi is masked to the spec's 6-bit range (0-63); the two spare
// high bits are always zero per this project's own encoding convention.
func NewQFI(qfi uint8) *IE {
	return &IE{Type: TypeQFI, Value: []byte{qfi & qfiMask}}
}

// QFIValue decodes a QFI IE, masking to the spec's 6-bit value range.
func (i *IE) QFIValue() (uint8, error) {
	if i.Type != TypeQFI {
		return 0, fmt.Errorf("IE type %d is not QFI (%d)", i.Type, TypeQFI)
	}
	if len(i.Value) < 1 {
		return 0, fmt.Errorf("QFI IE too short: %d octets", len(i.Value))
	}
	return i.Value[0] & qfiMask, nil
}
