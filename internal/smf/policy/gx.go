// Stage C Phase 9: the dynamic-policy counterpart to rule.go's static
// Rule. A DynamicRule is this SMF's resolved, already-unit-converted
// representation of one PCC rule the SMF's Gx client (internal/smf/gx)
// received from the configured PCRF — never authored locally. See
// internal/smf/gx's package doc comment for the hard "PCEF, never PCRF"
// boundary this stays inside: this package only holds and applies what
// the PCRF said, exactly like Rule only holds and applies what the
// operator's local YAML said.
package policy

import "net/netip"

// DynamicRule is one Gx-installed PCC rule (TS 29.212 Rel-15 §5.3.4
// Charging-Rule-Definition), decoded from Diameter AVPs by
// internal/smf/gx and expressed in this project's own units (kbps, not
// the AVP wire unit of bits per second — see internal/smf/gx's mapping.go
// doc comment for the conversion).
type DynamicRule struct {
	// Name is the Charging-Rule-Name AVP (TS 29.212 §5.3.6) uniquely
	// identifying this rule within the Gx session — used to correlate a
	// later Charging-Rule-Remove to this rule.
	Name string

	// HasQoS is false for a rule with no QoS-Information AVP (TS 29.212
	// §5.3.4: "If optional AVP(s)... are omitted... the previous
	// information remains valid" — a QoS-less rule is a valid
	// classification-only rule, e.g. for charging).
	HasQoS bool
	QCI    uint8
	// ARP: Priority-Level is mandatory within Allocation-Retention-
	// Priority when present (TS 29.212 §5.3.32: "{ Priority-Level }");
	// PCI/PVI are the raw 0/1 wire values per §5.3.46/§5.3.47 (0 =
	// ENABLED for both — see internal/config/smf.DedicatedBearerConfig's
	// doc comment for the same mapping applied to the static path).
	PL       uint8
	PCI, PVI uint8

	// HasMBR/HasGBR mirror Rule/DedicatedBearerRule's "0 means unset"
	// convention, but as an explicit bool here since a Gx rule's absence
	// of Max-Requested-Bandwidth-* or Guaranteed-Bitrate-* AVPs is
	// meaningfully different from an explicit 0 (TS 29.212 places no
	// "0 means unlimited" semantics on these AVPs).
	HasMBR    bool
	MBRULKbps uint64
	MBRDLKbps uint64
	HasGBR    bool
	GBRULKbps uint64
	GBRDLKbps uint64

	// Precedence is the rule's Precedence AVP (TS 29.212 §5.3.11: "A PCC
	// rule with the Precedence AVP with lower value shall be applied
	// before a PCC rule with the Precedence AVP with higher value"), when
	// HasPrecedence.
	HasPrecedence bool
	Precedence    uint32

	// Flows are the rule's service data flow filters, one per
	// Flow-Information AVP (TS 29.212 §5.3.53) whose Flow-Description this
	// project can express as a TFT packet filter (audit M-15; before it,
	// only the first entry's protocol and one port were kept).
	Flows []Flow
}

// Flow is one service data flow filter: TS 24.008 Table 10.5.162's
// packet filter components, where "the term local refers to the MS and
// the term remote refers to an external network entity". A zero port
// range (Lo=Hi=0) is any port; an invalid Remote is any address.
type Flow struct {
	Direction   uint8 // tft.Direction*
	HasProtocol bool
	Protocol    uint8
	Remote      netip.Prefix

	RemotePortLo, RemotePortHi uint16
	LocalPortLo, LocalPortHi   uint16
}

// BindingKey is what TS 23.203 §6.1.1.4 binds on: "The binding is created
// between service data flow(s) and the IP-CAN bearer which have the same
// QoS class identifier and ARP" (audit M-15).
type BindingKey struct {
	QCI          uint8
	PL, PCI, PVI uint8
}

// Key returns r's binding key.
func (r DynamicRule) Key() BindingKey {
	return BindingKey{QCI: r.QCI, PL: r.PL, PCI: r.PCI, PVI: r.PVI}
}

// GBR reports whether k's QCI is a GBR QCI (TS 23.203 Table 6.1.7-A's
// Resource Type column, see qci.go).
func (k BindingKey) GBR() bool {
	c, ok := LookupQCI(k.QCI)
	return ok && c.GBR
}

// Rule converts a local-policy dedicated bearer (an APN's
// fallback_local_policy, used when Gx CCR-I fails) into the rule the
// bearer binding function binds like a Gx one (audit M-15). Its single
// filter is a protocol and/or one remote port.
func (d *DedicatedBearerRule) Rule(name string) DynamicRule {
	r := DynamicRule{
		Name: name, HasQoS: true, QCI: d.QCI, PL: d.PL, PCI: d.PCI, PVI: d.PVI,
		HasGBR: d.GBRULKbps != 0 || d.GBRDLKbps != 0, GBRULKbps: d.GBRULKbps, GBRDLKbps: d.GBRDLKbps,
		MBRULKbps: d.MBRULKbps, MBRDLKbps: d.MBRDLKbps,
	}
	// "0 means use the GBR value" (DedicatedBearerRule's MBR doc comment).
	if r.MBRULKbps == 0 {
		r.MBRULKbps = d.GBRULKbps
	}
	if r.MBRDLKbps == 0 {
		r.MBRDLKbps = d.GBRDLKbps
	}
	r.HasMBR = r.MBRULKbps != 0 || r.MBRDLKbps != 0
	if d.HasProtocol || d.HasRemotePort {
		f := Flow{Direction: d.Direction, HasProtocol: d.HasProtocol, Protocol: d.Protocol}
		if d.HasRemotePort {
			f.RemotePortLo, f.RemotePortHi = d.RemotePort, d.RemotePort
		}
		r.Flows = []Flow{f}
	}
	return r
}
