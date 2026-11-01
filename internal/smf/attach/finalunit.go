package attach

import (
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gy"
)

// Action is what this SMF does once a final grant is used up (audit C-4,
// RFC 4006 §5.6, docs/compliance/c4-final-unit-indication.md).
type Action int

const (
	// ActionTerminate releases the PDN connection — RFC 4006 §5.6.1 ("the
	// service element MUST terminate the service"), and also this SMF's
	// TS 23.203 §6.1.8 default termination action (user decision).
	ActionTerminate Action = iota
	ActionRedirect
	ActionRestrict
)

// FinalAction resolves fu's Final-Unit-Action against what the UPF can
// enforce. RFC 4006 §8.35: TERMINATE "is the default handling, applicable
// whenever the credit-control client receives an unsupported
// Final-Unit-Action value". So TERMINATE is also used for:
//   - an unknown action value;
//   - REDIRECT without a Redirect-Server (§8.34: "If the Final-Unit-Action
//     AVP is set to REDIRECT at least the Redirect-Server AVP MUST be
//     present");
//   - a UPF that did not advertise what the action needs (QUOAC, PDIU,
//     TREU — dataplane.Provisioner.SupportsFinalUnitActions).
func FinalAction(fu *gy.FinalUnit, prov dataplane.Provisioner) Action {
	if fu == nil {
		return ActionTerminate
	}
	switch fu.Action {
	case gy.FinalUnitRedirect:
		if fu.HasRedirect && prov.SupportsFinalUnitActions(true) {
			return ActionRedirect
		}
	case gy.FinalUnitRestrictAccess:
		if prov.SupportsFinalUnitActions(false) {
			return ActionRestrict
		}
	}
	return ActionTerminate
}

// QuotaActionFor is the UPF quota action for fu: REDIRECT a FAR with
// Redirect Information (TS 29.244 §5.4.7), RESTRICT_ACCESS a DROP FAR
// (the allow-list PDRs out-rank it). The Diameter Redirect-Address-Type
// values (RFC 4006 §8.38) equal the PFCP Redirect Address Type values 0-3
// (TS 29.244 Table 8.2.20-1: "as specified in clauses 8.38 and 8.39 of
// IETF RFC 4006").
func QuotaActionFor(fu *gy.FinalUnit) *dataplane.QuotaAction {
	if fu == nil || fu.Action != gy.FinalUnitRedirect || !fu.HasRedirect {
		return &dataplane.QuotaAction{}
	}
	return &dataplane.QuotaAction{Redirect: &pfcpie.RedirectInformation{
		AddressType: uint8(fu.RedirectAddressType), Address: fu.RedirectAddress,
	}}
}
