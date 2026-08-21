// Stage C Phase 9: the dynamic-policy counterpart to rule.go's static
// Rule. A DynamicRule is this SMF's resolved, already-unit-converted
// representation of one PCC rule the SMF's Gx client (internal/smf/gx)
// received from the configured PCRF — never authored locally. See
// internal/smf/gx's package doc comment for the hard "PCEF, never PCRF"
// boundary this stays inside: this package only holds and applies what
// the PCRF said, exactly like Rule only holds and applies what the
// operator's local YAML said.
package policy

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

	// HasFilter/Protocol/RemotePort/Direction mirror
	// DedicatedBearerRule's single-packet-filter scope cut, sourced from
	// this rule's Flow-Information AVP(s) (TS 29.212 §5.3.53) — see
	// internal/smf/gx's mapping.go doc comment for why only the first
	// Flow-Information entry's Flow-Description is used.
	HasFilter     bool
	Protocol      uint8
	HasRemotePort bool
	RemotePort    uint16
	Direction     uint8 // tft.Direction*
}

// NeedsDedicatedBearer reports whether r's QCI implies a GBR bearer (TS
// 23.203 Table 6.1.7-A's Resource Type column, already local — see
// qci.go) — the condition Stage C Phase 9 uses to decide whether a
// Gx-installed rule should drive Stage B Phase 8's dedicated-bearer
// creation rather than only shaping the existing default bearer's QER.
func (r DynamicRule) NeedsDedicatedBearer() bool {
	if !r.HasQoS || r.QCI == 0 {
		return false
	}
	c, ok := LookupQCI(r.QCI)
	return ok && c.GBR
}

// ToDedicatedBearerRule converts r into the same DedicatedBearerRule shape
// Stage B Phase 8's static apn.PCC.DedicatedBearer already produces, so
// internal/smf/gtpc's createDedicatedBearer can be reused verbatim for a
// Gx-triggered dedicated bearer rather than duplicated. Caller must have
// already checked NeedsDedicatedBearer.
func (r DynamicRule) ToDedicatedBearerRule() *DedicatedBearerRule {
	return &DedicatedBearerRule{
		QCI: r.QCI, PCI: r.PCI, PVI: r.PVI, PL: r.PL,
		GBRULKbps: r.GBRULKbps, GBRDLKbps: r.GBRDLKbps,
		MBRULKbps: r.MBRULKbps, MBRDLKbps: r.MBRDLKbps,
		HasProtocol:   r.HasFilter,
		Protocol:      r.Protocol,
		HasRemotePort: r.HasRemotePort,
		RemotePort:    r.RemotePort,
		Direction:     r.Direction,
	}
}
