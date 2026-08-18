// Package dataplane defines the seam between the SMF's session/policy
// core and the user-plane node that actually forwards packets, and (as of
// Stage A Phase 3) the real implementation of that seam backed by PFCP.
//
// Per CLAUDE.md rule C21 ("PFCP state is authoritative, BPF state is
// derived"), PFCPProvisioner below performs a real PFCP Session
// Establishment/Deletion exchange with the UPF; there is still no
// XDP/eBPF dataplane (Stage A Phase 4), so PFCPProvisioner's PDR/FAR
// construction is the actual policy model, not a placeholder.
package dataplane

import (
	"context"
	"fmt"
	"net/netip"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/smf/seid"
	"vectorcore-upf/internal/smf/teid"
)

// FTEID is a user-plane F-TEID (TEID + IPv4 address).
type FTEID struct {
	TEID uint32
	IPv4 netip.Addr
}

// SessionRef is what a Provisioner needs to provision user-plane state
// for a new session's default bearer.
type SessionRef struct {
	IMSI string
	EBI  uint8
	// UEIP is the allocated UE IPv4 address — the downlink PDR match key.
	UEIP netip.Addr
	// SGWUplinkFTEID is the SGW-U's S5/S8-U F-TEID (Bearer Context
	// instance 2 from the Create Session Request), used as the downlink
	// FAR's Outer Header Creation target. Zero value if the SGW didn't
	// include it — see Provision's doc comment for what happens then.
	SGWUplinkFTEID FTEID
	// NetworkInstance is this session's APN's Network Instance identifier
	// (TS 29.244 Rel-15 §8.2.4), set on the uplink FAR's Forwarding
	// Parameters so the UPF can resolve which local SGi interface this
	// session's uplink traffic egresses through — see
	// docs/compliance/phase4-xdp-ebpf-dataplane.md's fix-up addendum for
	// why this can't be a Linux interface name in SMF config (the SMF may
	// run on a different host than the UPF). Empty is legal (Network
	// Instance is O per Table 7.5.2.3-2) but means the UPF cannot
	// disambiguate multiple SGi interfaces for this session.
	NetworkInstance string
}

// Provisioned is what a successful Provision call returns: the PGW-U-role
// S5/S8-U F-TEID to advertise to the SGW, and the PFCP SEID needed to
// address this session for Release (and, later, Modification).
type Provisioned struct {
	FTEID FTEID
	SEID  uint64
}

// Provisioner provisions PGW-U-role user-plane state for a session's
// default bearer and returns the S5/S8-U F-TEID to advertise to the SGW.
type Provisioner interface {
	Provision(ctx context.Context, sess SessionRef) (Provisioned, error)
	Release(ctx context.Context, sess SessionRef, p Provisioned)
}

// StubProvisioner is the Stage A Phase 2 placeholder Provisioner,
// retained for tests that want a UPF-free double. It does not talk to any
// UPF process.
type StubProvisioner struct {
	upfAddr netip.Addr
	teids   *teid.Allocator
	seids   *seid.Allocator
}

// NewStubProvisioner creates a StubProvisioner that hands out F-TEIDs
// pointing at upfAddr.
func NewStubProvisioner(upfAddr netip.Addr) *StubProvisioner {
	return &StubProvisioner{upfAddr: upfAddr, teids: teid.NewAllocator(), seids: seid.NewAllocator()}
}

func (s *StubProvisioner) Provision(_ context.Context, _ SessionRef) (Provisioned, error) {
	t, err := s.teids.Alloc()
	if err != nil {
		return Provisioned{}, fmt.Errorf("dataplane: stub TEID allocation: %w", err)
	}
	sd, err := s.seids.Alloc()
	if err != nil {
		s.teids.Free(t)
		return Provisioned{}, fmt.Errorf("dataplane: stub SEID allocation: %w", err)
	}
	return Provisioned{FTEID: FTEID{TEID: t, IPv4: s.upfAddr}, SEID: sd}, nil
}

func (s *StubProvisioner) Release(_ context.Context, _ SessionRef, p Provisioned) {
	s.teids.Free(p.FTEID.TEID)
	s.seids.Free(p.SEID)
}

// PFCPProvisioner is the real Provisioner: it performs PFCP Session
// Establishment/Deletion against the UPF per TS 29.244 Rel-15 §7.5.2/
// §7.5.6, compiling a session's default bearer into exactly two PDR/FAR
// pairs, matching the handoff's "Initial BPF State" UL/DL model at the
// PFCP level (Stage A Phase 4 compiles this into BPF maps; there is no
// QER/TFT/dedicated-bearer concept here — Stage B).
//
// PDR 1 (uplink): PDI{Source Interface=Access, F-TEID=CHOOSE} + Outer
// Header Removal(GTP-U/UDP/IPv4) + FAR ID=1. The UPF allocates its own
// S5/S8-U TEID (CHOOSE), returned in Created PDR and used as this
// session's UPFUserPlaneFTEID.
// FAR 1 (uplink forward): Apply Action=FORW, Forwarding Parameters{Dest
// Interface=Core[, Network Instance=sess.NetworkInstance]} — plain IP
// forward to SGi, no outer header (already removed at the PDR). Network
// Instance (TS 29.244 §8.2.4) is included when known so the UPF can
// resolve which of its (possibly several, per-APN) local SGi interfaces
// to use — see the Phase 4 fix-up addendum in
// docs/compliance/phase4-xdp-ebpf-dataplane.md.
//
// PDR 2 (downlink): PDI{Source Interface=Core, UE IP Address=<ue ip>,
// destination} + FAR ID=2 — matches packets destined to the UE arriving
// from the SGi/core side.
// FAR 2 (downlink forward): if sess.SGWUplinkFTEID is known (the common
// case — vectorcore-sgw's SGW-U pre-allocates its S5/S8-U TEID via its
// own PFCP before the SGW-C sends the Create Session Request, so this is
// included per TS 29.274 Table 7.2.1-2's condition), Apply Action=FORW
// with Forwarding Parameters{Dest Interface=Access, Outer Header
// Creation=GTP-U/UDP/IPv4 toward the SGW-U's F-TEID}. If unknown, Apply
// Action=DROP (provisional) — this phase's Modify Bearer handling
// (internal/smf/s5c) does not upgrade a DROP FAR to FORW later; that is a
// documented gap, not a silent one (see docs/compliance/phase3-pfcp-layer.md).
type PFCPProvisioner struct {
	client  *pfcpclient.Client
	cpSEIDs *seid.Allocator
}

// NewPFCPProvisioner creates a PFCPProvisioner backed by client.
func NewPFCPProvisioner(client *pfcpclient.Client) *PFCPProvisioner {
	return &PFCPProvisioner{client: client, cpSEIDs: seid.NewAllocator()}
}

const (
	pdrIDUplink   uint16 = 1
	pdrIDDownlink uint16 = 2
	farIDUplink   uint32 = 1
	farIDDownlink uint32 = 2
)

func (p *PFCPProvisioner) Provision(ctx context.Context, sess SessionRef) (Provisioned, error) {
	cpSEID, err := p.cpSEIDs.Alloc()
	if err != nil {
		return Provisioned{}, fmt.Errorf("dataplane: CP SEID allocation: %w", err)
	}

	createPDR1 := ie.NewCreatePDR(
		ie.NewPDRID(pdrIDUplink),
		ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4),
		ie.NewFARID(farIDUplink),
	)
	fwdParams1 := []*ie.IE{ie.NewDestinationInterface(ie.InterfaceCore)}
	if sess.NetworkInstance != "" {
		// Table 7.5.2.3-2: Network Instance is O, "identif[ies] the Network
		// instance towards which to send the outgoing packet" — this is
		// the wire-level answer to "which SGi interface" without the SMF
		// ever naming a Linux interface itself.
		fwdParams1 = append(fwdParams1, ie.NewNetworkInstance(sess.NetworkInstance))
	}
	createFAR1 := ie.NewCreateFAR(
		ie.NewFARID(farIDUplink),
		ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(fwdParams1...),
	)

	createPDR2 := ie.NewCreatePDR(
		ie.NewPDRID(pdrIDDownlink),
		ie.NewPrecedence(200),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ie.NewUEIPAddressDest(sess.UEIP)),
		ie.NewFARID(farIDDownlink),
	)
	var far2Children []*ie.IE
	far2Children = append(far2Children, ie.NewFARID(farIDDownlink))
	if sess.SGWUplinkFTEID.TEID != 0 && sess.SGWUplinkFTEID.IPv4.IsValid() {
		far2Children = append(far2Children,
			ie.NewApplyAction(ie.ApplyActionFORW),
			ie.NewForwardingParameters(
				ie.NewDestinationInterface(ie.InterfaceAccess),
				ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sess.SGWUplinkFTEID.TEID, sess.SGWUplinkFTEID.IPv4),
			),
		)
	} else {
		far2Children = append(far2Children, ie.NewApplyAction(ie.ApplyActionDROP))
	}
	createFAR2 := ie.NewCreateFAR(far2Children...)

	result, err := p.client.EstablishSession(ctx, cpSEID, []*ie.IE{createPDR1, createPDR2}, []*ie.IE{createFAR1, createFAR2})
	if err != nil {
		p.cpSEIDs.Free(cpSEID)
		return Provisioned{}, fmt.Errorf("dataplane: PFCP Session Establishment: %w", err)
	}

	upfF, err := findCreatedPDRFTEID(result.CreatedPDRs, pdrIDUplink)
	if err != nil {
		// Roll back: the UPF did create a session, but without a usable
		// uplink TEID this session is useless — delete it rather than
		// leaking UPF state.
		p.client.DeleteSession(ctx, result.UPSEID) //nolint:errcheck
		p.cpSEIDs.Free(cpSEID)
		return Provisioned{}, fmt.Errorf("dataplane: %w", err)
	}

	return Provisioned{FTEID: FTEID{TEID: upfF.TEID, IPv4: upfF.IPv4}, SEID: result.UPSEID}, nil
}

func (p *PFCPProvisioner) Release(ctx context.Context, _ SessionRef, prov Provisioned) {
	if err := p.client.DeleteSession(ctx, prov.SEID); err != nil {
		// Nothing further to do — the session's local state is being torn
		// down regardless; a failed PFCP delete leaves orphaned UPF state
		// that a future re-audit / Stage A Phase 6 reconciliation would
		// need to address, same class of gap as vectorcore-sgw's own
		// re-attach remote-teardown-best-effort behavior.
		_ = err
	}
}

func findCreatedPDRFTEID(createdPDRs []*ie.IE, wantPDRID uint16) (ie.FTEIDValue, error) {
	for _, cpdr := range createdPDRs {
		children, err := cpdr.Children()
		if err != nil {
			continue
		}
		pdrIDIE := ie.Find(children, ie.TypePDRID)
		if pdrIDIE == nil {
			continue
		}
		id, err := pdrIDIE.PDRIDValue()
		if err != nil || id != wantPDRID {
			continue
		}
		fteidIE := ie.Find(children, ie.TypeFTEID)
		if fteidIE == nil {
			return ie.FTEIDValue{}, fmt.Errorf("Created PDR %d missing F-TEID", wantPDRID)
		}
		f, isChoose, err := fteidIE.FTEIDPFCPValue()
		if err != nil {
			return ie.FTEIDValue{}, fmt.Errorf("Created PDR %d F-TEID: %w", wantPDRID, err)
		}
		if isChoose {
			return ie.FTEIDValue{}, fmt.Errorf("Created PDR %d F-TEID unexpectedly still CHOOSE", wantPDRID)
		}
		return f, nil
	}
	return ie.FTEIDValue{}, fmt.Errorf("no Created PDR for PDR ID %d in Session Establishment Response", wantPDRID)
}
