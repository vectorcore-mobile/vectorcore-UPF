package dataplane

import (
	"context"
	"fmt"
	"net/netip"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
)

// Audit C-4: the PFCP side of the OCS's Final-Unit-Indication (RFC 4006
// §5.6), see docs/compliance/c4-final-unit-indication.md.
//
//   - The quota action is a FAR (farIDQuotaAction) named by the URR's FAR
//     ID for Quota Action, which the UPF applies itself when the final
//     quota is used up (TS 29.244 §5.2.2.2.1, Annex C.2.1.1 Figure
//     C.2.1.1-2): a DROP FAR for RESTRICT_ACCESS, or a FAR with Redirect
//     Information and Destination Interface Access for REDIRECT (§5.4.7:
//     "For HTTP traffic redirection ... the CP function shall set the
//     Destination Interface IE in the FAR to "Access"").
//   - The allow-list (Restriction-Filter-Rules, Filter-Id lists, the
//     operator's own filters, the redirect server) is a set of PDRs that
//     out-rank the default bearer's and carry no URR, installed once the
//     restriction starts: uplink PDRs on the default bearer's Traffic
//     Endpoint (§5.2.1A.2 — the only way a later PDR may share the
//     UPF-allocated uplink F-TEID, §5.5.3), downlink PDRs on the UE
//     address. A permit rule uses the default bearer's FAR, a deny rule
//     farIDAllowDeny (DROP). Their SDF Filters are in downlink form for
//     both directions (§5.2.1A.2A).

const (
	farIDQuotaAction uint32 = 5
	farIDAllowDeny   uint32 = 6

	// Traffic Endpoint per uplink leg: the establishment leg (PDR 1) uses
	// trafficEndpointUplink, an access handover's other leg (PDR 5)
	// trafficEndpointUplinkAlt.
	trafficEndpointUplink    uint8 = 1
	trafficEndpointUplinkAlt uint8 = 2

	// Allow-list PDR IDs: uplink per Traffic Endpoint, downlink once. 32
	// each, the UPF dataplane's per-rule limit (bpf.MaxFilters). Clear of
	// the IDs above (1-5).
	allowULBase1 uint16 = 32
	allowULBase2 uint16 = 96
	allowDLBase  uint16 = 64
	// MaxAllowRules is the most rules an allow-list may have per direction.
	MaxAllowRules = 32
)

// trafficEndpointFor is the Traffic Endpoint of the uplink leg whose PDR
// is pdrID (0: the establishment leg).
func trafficEndpointFor(pdrID uint16) uint8 {
	if pdrID == pdrIDUplinkAlt {
		return trafficEndpointUplinkAlt
	}
	return trafficEndpointUplink
}

// QuotaAction is what the UPF does with the default bearer's traffic once
// its URR's quota is used up. Redirect nil: drop.
type QuotaAction struct {
	Redirect *ie.RedirectInformation
}

// AllowRule is one allow-list entry: an SDF filter in downlink form (TS
// 29.212 §5.4.2, remote = "source"), its direction, and whether it
// permits or denies.
type AllowRule struct {
	Uplink bool
	Permit bool
	Filter ie.SDFFilter
}

// AllowList is an installed allow-list, as ChangeCredit must know it to
// remove it.
type AllowList struct {
	UplinkPDRs, DownlinkPDRs []uint16
}

// CreditChange is one PFCP Session Modification of a session's online
// charging state.
type CreditChange struct {
	SEID uint64
	// Quota, when set, re-arms the default URR's Volume Threshold and
	// Volume Quota (both, see Provisioner.RenewVolumeQuota). Zero applies
	// the quota action at once (TS 29.244 §5.2.2.3.1).
	Quota *uint64
	// SetQuotaAction creates the quota-action FAR (or, when
	// QuotaActionExists, updates it) and names it in the URR.
	SetQuotaAction    *QuotaAction
	QuotaActionExists bool
	// RemoveQuotaAction removes the quota-action FAR; the UPF then stops
	// forwarding at the quota again.
	RemoveQuotaAction bool
	// InstallAllowList installs these rules on the uplink leg whose PDR is
	// UplinkPDRID (its Traffic Endpoint) and the UE addresses.
	InstallAllowList []AllowRule
	UplinkPDRID      uint16
	UEIP, UEIPv6     netip.Addr
	// RemoveAllowList removes an installed allow-list.
	RemoveAllowList *AllowList
}

// ChangeCredit implements Provisioner.ChangeCredit as one PFCP Session
// Modification (applied atomically by the UPF, audit H-3). It returns the
// allow-list it installed.
func (p *PFCPProvisioner) ChangeCredit(ctx context.Context, c CreditChange) (AllowList, error) {
	params, installed, err := creditModification(c)
	if err != nil {
		return AllowList{}, err
	}
	if _, err := p.client.ModifySessionFull(ctx, c.SEID, params); err != nil {
		return AllowList{}, fmt.Errorf("dataplane: PFCP Session Modification (online charging): %w", err)
	}
	return installed, nil
}

// SupportsFinalUnitActions reports whether the UPF advertised what
// REDIRECT and RESTRICT_ACCESS need: QUOAC (FAR ID for Quota Action),
// PDIU (Traffic Endpoints for the uplink allow-list) and, for REDIRECT,
// TREU (Redirect Information) — TS 29.244 Table 8.2.25-1.
func (p *PFCPProvisioner) SupportsFinalUnitActions(redirect bool) bool {
	need := ie.UPFunctionFeaturesQUOAC | ie.UPFunctionFeaturesPDIU
	if redirect {
		need |= ie.UPFunctionFeaturesTREU
	}
	return p.client.UPFeatures()&need == need
}

func creditModification(c CreditChange) (message.SessionModificationRequestParams, AllowList, error) {
	var params message.SessionModificationRequestParams
	var installed AllowList
	if len(c.InstallAllowList) > 0 && c.RemoveAllowList != nil {
		// The UPF applies Create PDR before Remove PDR, so a replacement
		// reusing IDs would delete the new rules.
		return params, installed, fmt.Errorf("dataplane: an allow-list cannot be installed and removed in one change")
	}

	var urrChildren []*ie.IE
	if c.Quota != nil {
		v := ie.Volume{HasTotal: true, Total: *c.Quota}
		urrChildren = append(urrChildren, ie.NewVolumeThreshold(v), ie.NewVolumeQuota(v))
	}
	switch {
	case c.SetQuotaAction != nil:
		far := quotaActionFAR(*c.SetQuotaAction, c.QuotaActionExists)
		if c.QuotaActionExists {
			params.UpdateFARs = append(params.UpdateFARs, far)
		} else {
			params.CreateFARs = append(params.CreateFARs, far)
			// Table 7.5.4.4: "FAR ID for Quota Action ... shall be present
			// if the FAR ID for Quota Action IE needs to be modified".
			urrChildren = append(urrChildren, ie.NewFARID(farIDQuotaAction))
		}
	case c.RemoveQuotaAction:
		params.RemoveFARs = append(params.RemoveFARs, ie.NewRemoveFAR(ie.NewFARID(farIDQuotaAction)))
	}
	if len(urrChildren) > 0 {
		params.UpdateURRs = append(params.UpdateURRs, ie.NewUpdateURR(append([]*ie.IE{ie.NewURRID(urrIDDefault)}, urrChildren...)...))
	}

	if c.RemoveAllowList != nil {
		for _, id := range append(append([]uint16(nil), c.RemoveAllowList.UplinkPDRs...), c.RemoveAllowList.DownlinkPDRs...) {
			params.RemovePDRs = append(params.RemovePDRs, ie.NewRemovePDR(ie.NewPDRID(id)))
		}
		params.RemoveFARs = append(params.RemoveFARs, ie.NewRemoveFAR(ie.NewFARID(farIDAllowDeny)))
	}
	if len(c.InstallAllowList) > 0 {
		te := trafficEndpointFor(c.UplinkPDRID)
		ulID := allowULBase1
		if te == trafficEndpointUplinkAlt {
			ulID = allowULBase2
		}
		dlID := allowDLBase
		var ul, dl int
		for _, r := range c.InstallAllowList {
			farID := farIDUplink
			if !r.Uplink {
				farID = farIDDownlink
			}
			if !r.Permit {
				farID = farIDAllowDeny
			}
			if r.Uplink {
				if ul == MaxAllowRules {
					return params, installed, fmt.Errorf("dataplane: more than %d uplink allow-list rules", MaxAllowRules)
				}
				id := ulID + uint16(ul)
				ul++
				// Precedence below every other PDR of the session (lower
				// value = higher precedence, TS 29.244 §8.2.11), in rule
				// order (RFC 6733 §4.3: "the first matched rule
				// terminating the evaluation").
				params.CreatePDRs = append(params.CreatePDRs, ie.NewCreatePDR(
					ie.NewPDRID(id), ie.NewPrecedence(uint32(ul)),
					ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewTrafficEndpointID(te), ie.NewSDFFilter(r.Filter)),
					ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4),
					ie.NewFARID(farID), ie.NewQERID(qerIDDefault),
				))
				installed.UplinkPDRs = append(installed.UplinkPDRs, id)
				continue
			}
			if dl == MaxAllowRules {
				return params, installed, fmt.Errorf("dataplane: more than %d downlink allow-list rules", MaxAllowRules)
			}
			id := dlID + uint16(dl)
			dl++
			params.CreatePDRs = append(params.CreatePDRs, ie.NewCreatePDR(
				ie.NewPDRID(id), ie.NewPrecedence(uint32(dl)),
				ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ueIPAddressDestIE(c.UEIP, c.UEIPv6), ie.NewSDFFilter(r.Filter)),
				ie.NewFARID(farID), ie.NewQERID(qerIDDefault),
			))
			installed.DownlinkPDRs = append(installed.DownlinkPDRs, id)
		}
		params.CreateFARs = append(params.CreateFARs, ie.NewCreateFAR(ie.NewFARID(farIDAllowDeny), ie.NewApplyAction(ie.ApplyActionDROP)))
	}
	return params, installed, nil
}

// quotaActionFAR builds the quota-action FAR: Create FAR, or Update FAR
// when it already exists (Table 7.5.4.3-1/-2: Apply Action and Update
// Forwarding Parameters' Redirect Information "shall be present if the
// instructions regarding the redirection of traffic by the UP function
// need to be modified").
func quotaActionFAR(qa QuotaAction, update bool) *ie.IE {
	if qa.Redirect == nil {
		if update {
			return ie.NewUpdateFAR(ie.NewFARID(farIDQuotaAction), ie.NewApplyAction(ie.ApplyActionDROP))
		}
		return ie.NewCreateFAR(ie.NewFARID(farIDQuotaAction), ie.NewApplyAction(ie.ApplyActionDROP))
	}
	fwd := []*ie.IE{ie.NewDestinationInterface(ie.InterfaceAccess), ie.NewRedirectInformation(*qa.Redirect)}
	if update {
		return ie.NewUpdateFAR(ie.NewFARID(farIDQuotaAction), ie.NewApplyAction(ie.ApplyActionFORW), ie.NewUpdateForwardingParameters(fwd...))
	}
	return ie.NewCreateFAR(ie.NewFARID(farIDQuotaAction), ie.NewApplyAction(ie.ApplyActionFORW), ie.NewForwardingParameters(fwd...))
}

// ChangeCredit records the change (see CreditChanges) and returns the
// allow-list PDR IDs the real provisioner would have used.
func (s *StubProvisioner) ChangeCredit(_ context.Context, c CreditChange) (AllowList, error) {
	_, installed, err := creditModification(c)
	if err != nil {
		return AllowList{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creditChanges = append(s.creditChanges, c)
	return installed, nil
}

// SupportsFinalUnitActions: the stub stands for a UPF with every feature.
func (s *StubProvisioner) SupportsFinalUnitActions(bool) bool { return !s.noFinalUnitActions }

// SetNoFinalUnitActions makes SupportsFinalUnitActions report false, as
// for a UPF without QUOAC/PDIU/TREU.
func (s *StubProvisioner) SetNoFinalUnitActions() {
	s.mu.Lock()
	s.noFinalUnitActions = true
	s.mu.Unlock()
}

// CreditChanges returns the ChangeCredit calls made so far.
func (s *StubProvisioner) CreditChanges() []CreditChange {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]CreditChange(nil), s.creditChanges...)
}
