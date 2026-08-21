package gx

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"vectorcore-upf/internal/gtpv2/tft"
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
)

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

	if flowGrp := findChild(g, avpFlowInformation, vendor3GPP); flowGrp != nil {
		if fg, ok := flowGrp.Data.(*diam.GroupedAVP); ok {
			applyFlowInformation(fg, &r)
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

// applyFlowInformation reads at most the first Flow-Information AVP's
// Flow-Description/Flow-Direction into r — TS 29.212 §5.3.4 allows
// multiple Flow-Information AVPs per rule ("*[ Flow-Information ]"), but
// this project's internal/gtpv2/tft carries only a single (protocol,
// remote-port) filter per bearer (the same documented scope cut Stage B
// Phase 8 made for the SGW-facing Bearer TFT IE) — additional
// Flow-Information entries beyond the first are DEFERRED, see the
// compliance doc.
func applyFlowInformation(g *diam.GroupedAVP, r *policy.DynamicRule) {
	descAVP := findChild(g, avpFlowDescription, vendor3GPP)
	if descAVP == nil {
		return
	}
	desc, ok := descAVP.Data.(datatype.OctetString)
	if !ok {
		return
	}
	proto, hasProto, port, hasPort, ok := ParseFlowDescription(string(desc))
	if !ok {
		return
	}
	r.Protocol, r.HasFilter = proto, hasProto || hasPort
	r.HasRemotePort, r.RemotePort = hasPort, port

	r.Direction = tft.DirectionBidirection
	if dirAVP := findChild(g, avpFlowDirection, vendor3GPP); dirAVP != nil {
		if d, ok := dirAVP.Data.(datatype.Enumerated); ok {
			switch int32(d) {
			case 1: // TS 29.212 §5.3.65: "DOWNLINK (1)"
				r.Direction = tft.DirectionDownlink
			case 2: // "UPLINK (2)"
				r.Direction = tft.DirectionUplink
			case 3: // "BIDIRECTIONAL (3)"
				r.Direction = tft.DirectionBidirection
			}
		}
	}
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

// ParseFlowDescription extracts (protocol, remote port) from a Gx
// Flow-Description AVP value — an IPFilterRule string per TS 29.214
// §5.4.2 (not a local spec; TS 29.212 §5.3.53 references it without
// redefining the grammar). Full IPFilterRule syntax is
// "action dir proto from src [ports] to dst [ports] [options]"
// (RFC 3588-derived, ipfw-style) — this project deliberately scopes down
// to exactly what internal/gtpv2/tft's Bearer TFT model already carries
// (a single IP protocol number plus a single remote port), the same
// scope cut Stage B Phase 8 made for the SGW-facing direction — full
// address/port-range/multi-clause filtering is DEFERRED, see the
// compliance doc.
//
// Recognized subset: "permit|deny <in|out> <proto> from <src> [<ports>]
// to <dst> [<ports>]", where <proto> is either a decimal IANA protocol
// number or the literal "ip" (wildcard, no protocol match — hasProtocol
// false), and a trailing numeric token immediately after "to <dst>" (or
// "from <src>") is taken as the single remote port. Returns ok=false for
// any input that doesn't parse as at least "action dir proto from .. to
// ..".
//
// This is a public function parsing content that originated from an
// external Diameter peer (the PCRF) — see FuzzParseFlowDescription in
// mapping_test.go (C20).
func ParseFlowDescription(s string) (protocol uint8, hasProtocol bool, remotePort uint16, hasRemotePort bool, ok bool) {
	fields := strings.Fields(s)
	if len(fields) < 6 {
		return 0, false, 0, false, false
	}
	// fields[0]=action fields[1]=dir fields[2]=proto fields[3]="from" ...
	if fields[3] != "from" {
		return 0, false, 0, false, false
	}
	toIdx := -1
	for i := 4; i < len(fields); i++ {
		if fields[i] == "to" {
			toIdx = i
			break
		}
	}
	if toIdx < 0 || toIdx+1 >= len(fields) {
		return 0, false, 0, false, false
	}
	if fields[2] != "ip" {
		n, err := strconv.ParseUint(fields[2], 10, 8)
		if err != nil {
			return 0, false, 0, false, false
		}
		protocol, hasProtocol = uint8(n), true
	}
	// A trailing numeric token after the destination address is this
	// project's scoped-down "remote port" — a port range ("N-M") takes
	// the range's first value, matching internal/gtpv2/tft's own
	// single-port model.
	if toIdx+2 < len(fields) {
		portTok := fields[toIdx+2]
		if idx := strings.IndexByte(portTok, '-'); idx > 0 {
			portTok = portTok[:idx]
		}
		if n, err := strconv.ParseUint(portTok, 10, 16); err == nil {
			remotePort, hasRemotePort = uint16(n), true
		}
	}
	return protocol, hasProtocol, remotePort, hasRemotePort, true
}
