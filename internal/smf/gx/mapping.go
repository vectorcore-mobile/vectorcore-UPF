package gx

import (
	"fmt"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/ipfilter"
	"vectorcore-upf/internal/smf/policy"
)

const vendor3GPP = 10415 // TS 29.212 §5.1: "vendor identifier assigned by IANA to 3GPP... is 10415"

// AVP codes not exported by github.com/fiorix/go-diameter/v4/diam/avp
// (which only defines RFC 6733 base + a handful of 3GPP applications it
// ships example dictionaries for) — every value here is cited in
// docs/compliance/phase9-gx-diameter-client.md against
// docs/specs/29212-f90.doc, and duplicated (not imported) from dict.go's
// XML so this file has no compile-time dependency on dict.go's string
// parsing succeeding.
const (
	avpChargingRuleName            = 1005 // TS 29.212 §5.3.6
	avpFlowInformation             = 1058 // §5.3.53
	avpFlowDescription             = 507  // §5.3.53's grouped members; type ref TS 29.214 §5.4.2
	avpFlowDirection               = 1080 // §5.3.65
	avpQoSInformation              = 1016 // §5.3.16
	avpQoSClassIdentifier          = 1028 // §5.3.17
	avpMaxRequestedBandwidthUL     = 516  // base RFC 4006 AVP, reused by §5.3.16's grouped ABNF
	avpMaxRequestedBandwidthDL     = 515
	avpGuaranteedBitrateUL         = 1026 // §5.3.26
	avpGuaranteedBitrateDL         = 1025 // §5.3.25
	avpAllocationRetentionPriority = 1034 // §5.3.32
	avpPriorityLevel               = 1046 // §5.3.45
	avpPreemptionCapability        = 1047 // §5.3.46
	avpPreemptionVulnerability     = 1048 // §5.3.47
	// Audit M-3/M-15 (docs/compliance/m3-m15-apn-ambr-bearer-binding.md):
	avpPrecedence = 1010 // §5.3.11 "The Precedence AVP (AVP code 1010) is of type Unsigned32."
	// §5.3.39 "The APN-Aggregate-Max-Bitrate-DL AVP (AVP code 1040) is of
	// type Unsigned32"; §5.3.40 "... -UL AVP (AVP code 1041)".
	avpAPNAggregateMaxBitrateDL = 1040
	avpAPNAggregateMaxBitrateUL = 1041
)

// kbpsToBps converts this project's kbps into a Gx bitrate AVP's bits per
// second, saturating at the Unsigned32 maximum (§5.3.39: values above it
// need the Extended-BW-NR feature this client does not support).
func kbpsToBps(kbps uint64) uint32 {
	if kbps > (1<<32-1)/1000 {
		return 1<<32 - 1
	}
	return uint32(kbps * 1000)
}

// apnAMBRFrom reads the authorized APN-AMBR from a CCA's or RAR's
// command-level QoS-Information (TS 29.212 §4.5.5.7: "The authorized QoS
// per APN, if provisioned by the PCRF, shall be provisioned at RAR or CCA
// command level using the QoS-Information AVP"), or nil if absent. A
// direction the PCRF leaves out keeps no limit from this message (0).
func apnAMBRFrom(avps []*diam.AVP) *policy.AMBR {
	for _, a := range avps {
		if a.Code != avpQoSInformation || a.VendorID != vendor3GPP {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		var out policy.AMBR
		found := false
		if v := findChild(g, avpAPNAggregateMaxBitrateUL, vendor3GPP); v != nil {
			if n, ok := v.Data.(datatype.Unsigned32); ok {
				out.UL, found = bpsToKbps(uint32(n)), true
			}
		}
		if v := findChild(g, avpAPNAggregateMaxBitrateDL, vendor3GPP); v != nil {
			if n, ok := v.Data.(datatype.Unsigned32); ok {
				out.DL, found = bpsToKbps(uint32(n)), true
			}
		}
		if found {
			return &out
		}
	}
	return nil
}

// bpsToKbps converts a Gx Max-Requested-Bandwidth-*/Guaranteed-Bitrate-*
// AVP value (TS 29.212 §5.3.25: "guaranteed bitrate in bits per second")
// into this project's internal kbps unit (matching PFCP's own MBR/GBR IE
// unit, see internal/pfcp/ie and Stage B Phase 7's compliance doc).
// Rounds up (ceiling), never down: a GBR/MBR value is a floor/ceiling
// guarantee, and truncating down would silently under-provision what the
// PCRF actually authorized — a local, documented rounding choice (TS
// 29.212 does not mandate one, since it never itself performs this unit
// conversion).
func bpsToKbps(bps uint32) uint64 {
	return (uint64(bps) + 999) / 1000
}

// chargingRule is one Charging-Rule-Definition AVP's decoded content
// before conversion to policy.DynamicRule (kept separate so mapping
// errors can be attributed to a specific rule name).
func chargingRuleFromDefinition(g *diam.GroupedAVP) (policy.DynamicRule, error) {
	var r policy.DynamicRule
	nameAVP := findChild(g, avpChargingRuleName, vendor3GPP)
	if nameAVP == nil {
		// TS 29.212 §5.3.4 ABNF: "{ Charging-Rule-Name }" — M within
		// Charging-Rule-Definition.
		return r, fmt.Errorf("gx: Charging-Rule-Definition missing mandatory Charging-Rule-Name")
	}
	name, ok := nameAVP.Data.(datatype.OctetString)
	if !ok {
		return r, fmt.Errorf("gx: Charging-Rule-Name has unexpected AVP data type %T", nameAVP.Data)
	}
	r.Name = string(name)

	// TS 29.212 §5.3.4: "*[ Flow-Information ]" — every entry (audit
	// M-15).
	for _, a := range g.AVP {
		if a.Code != avpFlowInformation || a.VendorID != vendor3GPP {
			continue
		}
		if fg, ok := a.Data.(*diam.GroupedAVP); ok {
			if f, ok := flowFromInformation(fg); ok {
				r.Flows = append(r.Flows, f)
			}
		}
	}
	if p := findChild(g, avpPrecedence, vendor3GPP); p != nil {
		if v, ok := p.Data.(datatype.Unsigned32); ok {
			r.HasPrecedence, r.Precedence = true, uint32(v)
		}
	}
	if qosGrp := findChild(g, avpQoSInformation, vendor3GPP); qosGrp != nil {
		if qg, ok := qosGrp.Data.(*diam.GroupedAVP); ok {
			if err := applyQoSInformation(qg, &r); err != nil {
				return r, fmt.Errorf("gx: rule %q: %w", r.Name, err)
			}
		}
	}
	return r, nil
}

// flowFromInformation reads one Flow-Information AVP's Flow-Description
// and Flow-Direction. ok is false when the Flow-Description cannot be
// expressed as a TFT packet filter (see FlowFromDescription); the rule
// keeps its other flows.
func flowFromInformation(g *diam.GroupedAVP) (policy.Flow, bool) {
	descAVP := findChild(g, avpFlowDescription, vendor3GPP)
	if descAVP == nil {
		return policy.Flow{}, false
	}
	desc, ok := descAVP.Data.(datatype.OctetString)
	if !ok {
		return policy.Flow{}, false
	}
	f, err := FlowFromDescription(string(desc))
	if err != nil {
		return policy.Flow{}, false
	}
	// §5.3.65: "UNSPECIFIED (0) ... The service data flow detection shall
	// apply the filter for uplink traffic as if the filter was
	// bidirectional"; an absent Flow-Direction is treated the same.
	f.Direction = tft.DirectionBidirection
	if dirAVP := findChild(g, avpFlowDirection, vendor3GPP); dirAVP != nil {
		if d, ok := dirAVP.Data.(datatype.Enumerated); ok {
			switch int32(d) {
			case 1: // "DOWNLINK (1)"
				f.Direction = tft.DirectionDownlink
			case 2: // "UPLINK (2)"
				f.Direction = tft.DirectionUplink
			}
		}
	}
	return f, true
}

// applyQoSInformation reads QoS-Class-Identifier, Max-Requested-Bandwidth-
// UL/DL, Guaranteed-Bitrate-UL/DL, and the nested Allocation-Retention-
// Priority group into r, per TS 29.212 §5.3.16's grouped ABNF.
func applyQoSInformation(g *diam.GroupedAVP, r *policy.DynamicRule) error {
	if qciAVP := findChild(g, avpQoSClassIdentifier, vendor3GPP); qciAVP != nil {
		qci, ok := qciAVP.Data.(datatype.Enumerated)
		if !ok {
			return fmt.Errorf("QoS-Class-Identifier has unexpected AVP data type %T", qciAVP.Data)
		}
		// TS 29.212 §5.3.17: "The allowed values for the standard QCIs
		// are defined in Table 6.1.7 of 3GPP TS 23.203" — validated
		// against the same table Stage B Phase 7 already extracted
		// (internal/smf/policy.StandardQCITable), not re-derived here.
		if _, ok := policy.LookupQCI(uint8(qci)); !ok {
			return fmt.Errorf("QoS-Class-Identifier %d is not a TS 23.203 Table 6.1.7-A standardized QCI", qci)
		}
		r.QCI = uint8(qci)
		r.HasQoS = true
	}
	if mbrUL := findChild(g, avpMaxRequestedBandwidthUL, vendor3GPP); mbrUL != nil {
		if v, ok := mbrUL.Data.(datatype.Unsigned32); ok {
			r.HasMBR, r.MBRULKbps = true, bpsToKbps(uint32(v))
		}
	}
	if mbrDL := findChild(g, avpMaxRequestedBandwidthDL, vendor3GPP); mbrDL != nil {
		if v, ok := mbrDL.Data.(datatype.Unsigned32); ok {
			r.HasMBR, r.MBRDLKbps = true, bpsToKbps(uint32(v))
		}
	}
	if gbrUL := findChild(g, avpGuaranteedBitrateUL, vendor3GPP); gbrUL != nil {
		if v, ok := gbrUL.Data.(datatype.Unsigned32); ok {
			r.HasGBR, r.GBRULKbps = true, bpsToKbps(uint32(v))
		}
	}
	if gbrDL := findChild(g, avpGuaranteedBitrateDL, vendor3GPP); gbrDL != nil {
		if v, ok := gbrDL.Data.(datatype.Unsigned32); ok {
			r.HasGBR, r.GBRDLKbps = true, bpsToKbps(uint32(v))
		}
	}
	// TS 23.401 §4.7.3: "MBR >= GBR" — a GBR rule with no explicit MBR
	// uses the GBR value, matching DedicatedBearerRule's own documented
	// "0 means use the GBR value" convention (internal/smf/policy/rule.go).
	if r.HasGBR && !r.HasMBR {
		r.HasMBR, r.MBRULKbps, r.MBRDLKbps = true, r.GBRULKbps, r.GBRDLKbps
	}
	if arpAVP := findChild(g, avpAllocationRetentionPriority, vendor3GPP); arpAVP != nil {
		arpGrp, ok := arpAVP.Data.(*diam.GroupedAVP)
		if !ok {
			return fmt.Errorf("Allocation-Retention-Priority has unexpected AVP data type %T", arpAVP.Data)
		}
		plAVP := findChild(arpGrp, avpPriorityLevel, vendor3GPP)
		if plAVP == nil {
			// TS 29.212 §5.3.32 ABNF: "{ Priority-Level }" — M within ARP.
			return fmt.Errorf("Allocation-Retention-Priority missing mandatory Priority-Level")
		}
		pl, ok := plAVP.Data.(datatype.Unsigned32)
		if !ok {
			return fmt.Errorf("Priority-Level has unexpected AVP data type %T", plAVP.Data)
		}
		r.PL = uint8(pl)
		// §5.3.46/§5.3.47: 0 = ENABLED, 1 = DISABLED for both — absence
		// means "not asserted"; this project's raw-bit convention
		// (internal/config/smf.DedicatedBearerConfig) treats an absent
		// AVP the same as the safer DISABLED(1)/no-preemption default.
		r.PCI, r.PVI = 1, 1
		if pciAVP := findChild(arpGrp, avpPreemptionCapability, vendor3GPP); pciAVP != nil {
			if v, ok := pciAVP.Data.(datatype.Enumerated); ok {
				r.PCI = uint8(v)
			}
		}
		if pviAVP := findChild(arpGrp, avpPreemptionVulnerability, vendor3GPP); pviAVP != nil {
			if v, ok := pviAVP.Data.(datatype.Enumerated); ok {
				r.PVI = uint8(v)
			}
		}
	}
	return nil
}

// findChild returns the first AVP in g matching code/vendorID, or nil.
func findChild(g *diam.GroupedAVP, code uint32, vendorID uint32) *diam.AVP {
	for _, a := range g.AVP {
		if a.Code == code && a.VendorID == vendorID {
			return a
		}
	}
	return nil
}

// FlowFromDescription converts a Gx Flow-Description AVP value — an
// IPFilterRule (TS 29.212 §5.3.53 / §5.4.2, RFC 6733 §4.3, parsed by
// internal/ipfilter) — into a service data flow filter. The remote end is
// the rule's src for "out" (to the terminal) and its dst for "in" (from
// the terminal) — ipfilter.Rule.Remote/Local, RFC 6733 §4.3. Before audit
// M-15 the port after "to <dst>" was taken as the remote port, which for
// the usual "permit out ... from <remote> <port> to assigned <port>" is
// the UE's own port.
//
// The local (UE) address is not part of the filter: it is the UE itself
// ("assigned"), and a TFT local-address component needs the UE's support
// for it (TS 24.008 Table 10.5.162). A port list with more than one range
// or a "deny" rule cannot be one TFT packet filter and is rejected, as is
// anything ipfilter.Parse rejects.
//
// This is a public function parsing content that originated from an
// external Diameter peer (the PCRF) — see FuzzFlowFromDescription in
// mapping_test.go (C20).
func FlowFromDescription(s string) (policy.Flow, error) {
	r, err := ipfilter.Parse(s)
	if err != nil {
		return policy.Flow{}, err
	}
	if r.Action != ipfilter.Permit {
		return policy.Flow{}, fmt.Errorf("gx: Flow-Description %q: only permit rules describe a flow", s)
	}
	remote, local := r.Remote(), r.Local()
	if len(remote.Ports) > 1 || len(local.Ports) > 1 {
		return policy.Flow{}, fmt.Errorf("gx: Flow-Description %q: a port list cannot be one packet filter", s)
	}
	for _, ps := range [][]ipfilter.PortRange{remote.Ports, local.Ports} {
		if len(ps) == 1 && ps[0].Hi == 0 {
			// Port 0 matches no real flow, and 0 is this model's "any".
			return policy.Flow{}, fmt.Errorf("gx: Flow-Description %q: port 0", s)
		}
	}
	f := policy.Flow{HasProtocol: r.Proto != 0, Protocol: r.Proto}
	if remote.Prefix.IsValid() {
		f.Remote = remote.Prefix.Masked()
	}
	if len(remote.Ports) == 1 {
		f.RemotePortLo, f.RemotePortHi = remote.Ports[0].Lo, remote.Ports[0].Hi
	}
	if len(local.Ports) == 1 {
		f.LocalPortLo, f.LocalPortHi = local.Ports[0].Lo, local.Ports[0].Hi
	}
	return f, nil
}
