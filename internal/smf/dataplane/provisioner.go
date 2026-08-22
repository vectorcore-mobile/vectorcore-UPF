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

// ueIPAddressDestIE (Stage E Phase 13) builds the correct downlink-
// matching UE IP Address IE variant for whichever of v4/v6 are valid —
// dedicated bearers (bearer.UEIP alone, below) stay IPv4-only this phase,
// only the default bearer's PDI (sess.UEIP/UEIPv6) can be dual-stack.
func ueIPAddressDestIE(v4, v6 netip.Addr) *ie.IE {
	switch {
	case v4.IsValid() && v6.IsValid():
		return ie.NewUEIPAddressDestV4V6(v4, v6)
	case v6.IsValid():
		return ie.NewUEIPAddressDestV6(v6)
	default:
		return ie.NewUEIPAddressDest(v4)
	}
}

// SessionRef is what a Provisioner needs to provision user-plane state
// for a new session's default bearer.
type SessionRef struct {
	IMSI string
	EBI  uint8
	// UEIP is the allocated UE IPv4 address — the downlink PDR match key.
	UEIP netip.Addr
	// UEIPv6 (Stage E Phase 13) is this session's allocated /64 prefix
	// address, valid when the PDN Type is IPv6 or IPv4v6 — see
	// internal/smf/attach.Params.UEIPv6's doc comment. Zero value if this
	// session is IPv4-only.
	UEIPv6 netip.Addr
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
	// QoS is this default bearer's resolved QER inputs (Stage B Phase 7),
	// already computed by internal/smf/gtpc.Handler from the peer-supplied
	// Bearer QoS IE and this APN's local static PCC policy
	// (internal/smf/policy) — this package stays free of any policy/QCI
	// decision-making of its own, it only compiles already-resolved
	// values into PFCP QER/Transport Level Marking IEs.
	QoS SessionQoS
	// Charging is this session's usage-reporting configuration (Stage C
	// Phase 10). When Enabled is false, no URR is created — matching this
	// package's existing "test double with no policy concept is still a
	// valid session" pattern for QoS above.
	Charging SessionCharging
	// HeaderEnrichment (Stage F Phase 14) is this session's resolved
	// header-enrichment content, already computed by internal/smf/attach
	// from this APN's policy.HeaderEnrichmentRule and the session's
	// MSISDN — same "already-resolved, not a policy decision this package
	// makes" separation as QoS/Charging above.
	HeaderEnrichment SessionHeaderEnrichment
}

// SessionCharging is what PFCPProvisioner needs to build this session's
// URR (Usage Reporting Rule) IE, already resolved by internal/smf/gtpc or
// internal/smf/gy — not a policy decision this package makes itself, same
// separation as SessionQoS.
type SessionCharging struct {
	Enabled bool
	// InitialVolumeQuotaBytes is the total-octet Volume Quota to
	// provision at session establishment — from local config until Gy
	// (Phase 10b, not yet built) can grant a real OCS-issued quota.
	InitialVolumeQuotaBytes uint64
}

// SessionHeaderEnrichment (Stage F Phase 14) is this session's resolved
// header-enrichment content, or the zero value if disabled for this
// session's APN. Provision attaches this to the uplink FAR's Forwarding
// Parameters as a Header Enrichment IE (TS 29.244 §8.2.67) when Enabled —
// see PFCPProvisioner.Provision's Create FAR construction.
type SessionHeaderEnrichment struct {
	Enabled bool
	// HeaderName/Value are already fully resolved (the operator-configured
	// header name, and the session's actual attribute value, e.g. MSISDN)
	// by the time they reach here — this package/the UPF never resolves
	// subscriber data itself (rule C2/C21).
	HeaderName  string
	HeaderValue string
}

// SessionQoS is what PFCPProvisioner needs to build this session's QER and
// Transport Level Marking IEs — already-resolved values, not raw inputs
// (see SessionRef.QoS's doc comment).
type SessionQoS struct {
	// HasMBR/MBRUL/MBRDL: when HasMBR, the QER's MBR (kbps) — see
	// policy.Rule.EffectiveMBR. When false, no MBR IE is sent (unlimited).
	HasMBR bool
	MBRUL  uint64
	MBRDL  uint64
	// HasDSCP/DSCP: when HasDSCP, the Transport Level Marking DSCP (0-63)
	// to set on the downlink FAR — see policy.Rule.DSCPForQCI. When
	// false, no Transport Level Marking IE is sent (Stage A's flat/global
	// UPF-local fallback, if configured, still applies).
	HasDSCP bool
	DSCP    uint8
}

// Provisioned is what a successful Provision call returns: the PGW-U-role
// S5/S8-U F-TEID to advertise to the SGW, and the PFCP SEID needed to
// address this session for Release (and, later, Modification).
type Provisioned struct {
	FTEID FTEID
	// SEID is the UP-SEID (the UPF's own SEID for this session, from the
	// Session Establishment Response) — used to address every subsequent
	// PFCP request *to* the UPF (Release/Modification/UpdateQER/UpdateURR).
	SEID uint64
	// CPSEID (Stage C Phase 10b) is this SMF's own SEID for the session
	// (caller-allocated at Provision time — see PFCPProvisioner.Provision)
	// — the UPF echoes it as the PFCP header SEID on any request it sends
	// *to* the SMF (a Session Report Request, TS 29.244 Rel-15
	// §7.2.2.4.1's "the SEID used shall be set to a value that has been
	// previously provided by the receiving node" — the CP's own SEID,
	// since the CP is the receiver in that direction). Needed so
	// internal/smf/pfcpclient.ReportHandler's cpSEID parameter can be
	// correlated back to a *session.Session (see session.Manager.
	// GetByCPSEID) — before this phase there was no way to do that at
	// all, since CPSEID was allocated inside Provision and never returned.
	CPSEID uint64
}

// Provisioner provisions PGW-U-role user-plane state for a session's
// default bearer and returns the S5/S8-U F-TEID to advertise to the SGW.
//
// ProvisionBearer/ReleaseBearer (Stage B Phase 8) provision/release a
// single dedicated bearer's PDR/FAR/QER within an *already-established*
// PFCP session (via PFCP Session Modification, TS 29.244 §7.5.4/§7.5.5),
// not a new session — see PFCPProvisioner's doc comment for the
// one-dedicated-bearer-per-session scope cut.
type Provisioner interface {
	Provision(ctx context.Context, sess SessionRef) (Provisioned, error)
	Release(ctx context.Context, sess SessionRef, p Provisioned)
	ProvisionBearer(ctx context.Context, bearer DedicatedBearerRef) (FTEID, error)
	ReleaseBearer(ctx context.Context, seid uint64) error
	// UpdateBearerDownlinkPeer upgrades the dedicated bearer's downlink
	// FAR from its provisional DROP (set at ProvisionBearer time, since
	// the SGW-U's F-TEID for this bearer is not known until the Create
	// Bearer Response arrives) to FORW once sgwUplinkFTEID is known. This
	// closes, for the dedicated bearer specifically, the same class of gap
	// Provision's own doc comment documents as still-open for the default
	// bearer (whose analogous upgrade would arrive via Modify Bearer,
	// which this phase does not add FAR-upgrade logic to).
	UpdateBearerDownlinkPeer(ctx context.Context, seid uint64, sgwUplinkFTEID FTEID) error
	// UpdateDefaultBearerQoS re-provisions the default bearer's QER MBR
	// (Stage C Phase 9b — RAR-driven default-bearer QoS re-provisioning,
	// e.g. a Gx-pushed APN-AMBR change) via PFCP Update QER. The default
	// bearer is always non-GBR (see qerIDDefault's doc comment below), so
	// only MBR is settable here — Gate Status re-provisioning is not
	// triggered by anything in this project's scope yet.
	UpdateDefaultBearerQoS(ctx context.Context, seid uint64, qos SessionQoS) error
}

// DedicatedBearerRef is what a Provisioner needs to provision a dedicated
// bearer's user-plane state within an existing PFCP session (Stage B
// Phase 8).
type DedicatedBearerRef struct {
	SEID uint64 // the session's existing UPF SEID (Provisioned.SEID from the default bearer's Provision call)
	EBI  uint8
	UEIP netip.Addr
	// SGWUplinkFTEID is the SGW-U's S5/S8-U F-TEID for *this* bearer —
	// TS 29.274 Table 7.2.4-2, instance 2 ("S5/8-U SGW F-TEID") on the
	// Create Bearer Response, verified against vectorcore-sgw's
	// buildCreateBearerS5CResponseContext. Same role as
	// SessionRef.SGWUplinkFTEID for the default bearer, just sourced from
	// a different message.
	SGWUplinkFTEID  FTEID
	NetworkInstance string
	QoS             DedicatedBearerQoS
	// HasProtocol/Protocol/HasRemotePort/RemotePort are this bearer's
	// TFT-derived downlink classification (Stage B Phase 8's
	// downlink-classification fix-up) — the same protocol/remote-port
	// pair already used to build this bearer's Bearer TFT IE (see
	// internal/smf/gtpc.Handler.createDedicatedBearer), carried into PFCP
	// as an SDF Filter (TS 29.244 §8.2.5, internal/pfcp/ie.SDFFilter) so
	// the UPF's downlink PDR for this bearer is distinguishable from the
	// default bearer's UE-IP-only PDR. If neither is set, this bearer's
	// downlink PDR has no SDF Filter and falls back to the pre-fix-up
	// wildcard behavior (sharing the default bearer's entry) — callers
	// should always have at least one of these set, since createDedicatedBearer
	// only calls ProvisionBearer when apn.PCC.DedicatedBearer has a filter.
	HasProtocol   bool
	Protocol      uint8
	HasRemotePort bool
	RemotePort    uint16
}

// DedicatedBearerQoS is a dedicated bearer's resolved QER inputs,
// extending SessionQoS with GBR (Stage B Phase 8 — the default bearer is
// always non-GBR, see PFCPProvisioner's qerIDDefault comment; a dedicated
// bearer may be GBR-class).
type DedicatedBearerQoS struct {
	HasMBR       bool
	MBRUL, MBRDL uint64
	HasGBR       bool
	GBRUL, GBRDL uint64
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

func (s *StubProvisioner) ProvisionBearer(_ context.Context, _ DedicatedBearerRef) (FTEID, error) {
	t, err := s.teids.Alloc()
	if err != nil {
		return FTEID{}, fmt.Errorf("dataplane: stub bearer TEID allocation: %w", err)
	}
	return FTEID{TEID: t, IPv4: s.upfAddr}, nil
}

func (s *StubProvisioner) ReleaseBearer(_ context.Context, _ uint64) error { return nil }

func (s *StubProvisioner) UpdateBearerDownlinkPeer(_ context.Context, _ uint64, _ FTEID) error {
	return nil
}

func (s *StubProvisioner) UpdateDefaultBearerQoS(_ context.Context, _ uint64, _ SessionQoS) error {
	return nil
}

// PFCPProvisioner is the real Provisioner: it performs PFCP Session
// Establishment/Deletion against the UPF per TS 29.244 Rel-15 §7.5.2/
// §7.5.6, compiling a session's default bearer into exactly two PDR/FAR
// pairs plus one QER, matching the handoff's "Initial BPF State" UL/DL
// model at the PFCP level (Stage A Phase 4 compiles this into BPF maps;
// there is still no TFT/dedicated-bearer concept here — Stage B Phase 8).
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
// (internal/smf/gtpc) does not upgrade a DROP FAR to FORW later; that is a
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
	// qerIDDefault is this session's default-bearer QER.
	qerIDDefault uint32 = 1
	// urrIDDefault is this session's default-bearer URR (Stage C Phase
	// 10) — referenced by both the uplink and downlink PDR so a single
	// URR's Volume Measurement reports combined UL+DL usage, matching TS
	// 29.244's own example flows (§Annex A) where one URR covers both
	// directions of a bearer.
	urrIDDefault uint32 = 1

	// pdrID/farID/qerID for the dedicated bearer (Stage B Phase 8).
	// Fixed, non-allocator-derived IDs are safe because this project's
	// documented scope cut is exactly one dedicated bearer per session
	// (internal/smf/policy.DedicatedBearerRule's doc comment) — a second
	// dedicated bearer is future work, not silently unsupported (see
	// docs/compliance/phase8-dedicated-bearers-tft.md).
	pdrIDDedicatedUplink   uint16 = 3
	pdrIDDedicatedDownlink uint16 = 4
	farIDDedicatedUplink   uint32 = 3
	farIDDedicatedDownlink uint32 = 4
	qerIDDedicated         uint32 = 2
)

func (p *PFCPProvisioner) Provision(ctx context.Context, sess SessionRef) (Provisioned, error) {
	cpSEID, err := p.cpSEIDs.Alloc()
	if err != nil {
		return Provisioned{}, fmt.Errorf("dataplane: CP SEID allocation: %w", err)
	}

	pdr1Children := []*ie.IE{
		ie.NewPDRID(pdrIDUplink),
		ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4),
		ie.NewFARID(farIDUplink),
		ie.NewQERID(qerIDDefault),
	}
	pdr1Children = append(pdr1Children, urrIDIfCharging(sess)...)
	createPDR1 := ie.NewCreatePDR(pdr1Children...)
	fwdParams1 := []*ie.IE{ie.NewDestinationInterface(ie.InterfaceCore)}
	if sess.NetworkInstance != "" {
		// Table 7.5.2.3-2: Network Instance is O, "identif[ies] the Network
		// instance towards which to send the outgoing packet" — this is
		// the wire-level answer to "which SGi interface" without the SMF
		// ever naming a Linux interface itself.
		fwdParams1 = append(fwdParams1, ie.NewNetworkInstance(sess.NetworkInstance))
	}
	if sess.HeaderEnrichment.Enabled {
		// Stage F Phase 14: TS 29.244 §5.2.3 — "the CP function may
		// provide the UP function with header enrichment information for
		// uplink traffic, by including one or more Header Enrichment
		// IE(s) in the FAR['s Forwarding Parameters]." One IE this phase
		// (this project's HeaderEnrichmentRule supports exactly one
		// header per APN — see that type's doc comment).
		fwdParams1 = append(fwdParams1, ie.NewHeaderEnrichment(ie.HeaderTypeHTTP, sess.HeaderEnrichment.HeaderName, sess.HeaderEnrichment.HeaderValue))
	}
	createFAR1 := ie.NewCreateFAR(
		ie.NewFARID(farIDUplink),
		ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(fwdParams1...),
	)

	pdr2Children := []*ie.IE{
		ie.NewPDRID(pdrIDDownlink),
		ie.NewPrecedence(200),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ueIPAddressDestIE(sess.UEIP, sess.UEIPv6)),
		ie.NewFARID(farIDDownlink),
		ie.NewQERID(qerIDDefault),
	}
	pdr2Children = append(pdr2Children, urrIDIfCharging(sess)...)
	createPDR2 := ie.NewCreatePDR(pdr2Children...)
	var far2Children []*ie.IE
	far2Children = append(far2Children, ie.NewFARID(farIDDownlink))
	if sess.SGWUplinkFTEID.TEID != 0 && sess.SGWUplinkFTEID.IPv4.IsValid() {
		fwdParams2 := []*ie.IE{
			ie.NewDestinationInterface(ie.InterfaceAccess),
			ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sess.SGWUplinkFTEID.TEID, sess.SGWUplinkFTEID.IPv4),
		}
		if sess.QoS.HasDSCP {
			fwdParams2 = append(fwdParams2, ie.NewTransportLevelMarking(sess.QoS.DSCP))
		}
		far2Children = append(far2Children,
			ie.NewApplyAction(ie.ApplyActionFORW),
			ie.NewForwardingParameters(fwdParams2...),
		)
	} else {
		far2Children = append(far2Children, ie.NewApplyAction(ie.ApplyActionDROP))
	}
	createFAR2 := ie.NewCreateFAR(far2Children...)

	qerChildren := []*ie.IE{
		ie.NewQERID(qerIDDefault),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}), // M; no dynamic gating policy this phase
	}
	if sess.QoS.HasMBR {
		// TS 29.244 Table 7.5.2.5-1: "For EPC, this IE may be set to the
		// value of: the APN-AMBR, for a QER that is referenced by all the
		// PDRs of the non-GBR bearers of a PDN connection" — this
		// session's default bearer is always non-GBR (Stage B Phase 8 adds
		// GBR/dedicated bearers), so sess.QoS.MBRUL/DL is exactly that.
		qerChildren = append(qerChildren, ie.NewMBR(ie.BitRate{UL: sess.QoS.MBRUL, DL: sess.QoS.MBRDL}))
	}
	createQER := ie.NewCreateQER(qerChildren...)

	var createURRs []*ie.IE
	if sess.Charging.Enabled {
		// Reporting Triggers requests both VOLTH and VOLQU (ie/urr.go's
		// NewReportingTriggersVolume), so both a Volume Threshold and a
		// Volume Quota IE are required (Table 7.5.2.4-1's C condition for
		// each). This project uses the same value for both — threshold and
		// quota fire together, a simpler scope cut than TS 29.244's
		// Annex A grace-period example (threshold below quota, so the UPF
		// keeps passing traffic a bit longer after the warning report) —
		// documented in docs/compliance/phase10-pfcp-urr-usage-reporting.md.
		quota := ie.Volume{HasTotal: true, Total: sess.Charging.InitialVolumeQuotaBytes}
		createURRs = append(createURRs, ie.NewCreateURR(
			ie.NewURRID(urrIDDefault),
			ie.NewMeasurementMethodVolume(),
			ie.NewReportingTriggersVolume(),
			ie.NewVolumeThreshold(quota),
			ie.NewVolumeQuota(quota),
		))
	}

	result, err := p.client.EstablishSession(ctx, cpSEID, []*ie.IE{createPDR1, createPDR2}, []*ie.IE{createFAR1, createFAR2}, []*ie.IE{createQER}, createURRs)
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

	return Provisioned{FTEID: FTEID{TEID: upfF.TEID, IPv4: upfF.IPv4}, SEID: result.UPSEID, CPSEID: cpSEID}, nil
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

// ProvisionBearer adds one dedicated bearer's PDR/FAR/QER to an
// already-established PFCP session via Session Modification (Stage B
// Phase 8, TS 29.244 §7.5.4/§7.5.5) — mirrors Provision's default-bearer
// PDR/FAR/QER shape (uplink CHOOSE-F-TEID PDR + forward-to-core FAR,
// downlink UE-IP-matched PDR + forward-to-SGW-U FAR), with GBR added to
// the QER when bearer.QoS.HasGBR (TS 29.244 Table 7.5.2.5-1: GBR "shall
// be present if a GBR has been authorized for the QER" — never set for
// the default bearer's QER, see qerIDDefault's doc comment).
func (p *PFCPProvisioner) ProvisionBearer(ctx context.Context, bearer DedicatedBearerRef) (FTEID, error) {
	createPDR1 := ie.NewCreatePDR(
		ie.NewPDRID(pdrIDDedicatedUplink),
		ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4),
		ie.NewFARID(farIDDedicatedUplink),
		ie.NewQERID(qerIDDedicated),
	)
	fwdParams1 := []*ie.IE{ie.NewDestinationInterface(ie.InterfaceCore)}
	if bearer.NetworkInstance != "" {
		fwdParams1 = append(fwdParams1, ie.NewNetworkInstance(bearer.NetworkInstance))
	}
	createFAR1 := ie.NewCreateFAR(
		ie.NewFARID(farIDDedicatedUplink),
		ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(fwdParams1...),
	)

	pdiChildren2 := []*ie.IE{ie.NewSourceInterface(ie.InterfaceCore), ie.NewUEIPAddressDest(bearer.UEIP)}
	if bearer.HasProtocol || bearer.HasRemotePort {
		// TS 29.244 §8.2.5 SDF Filter (Stage B Phase 8's downlink-
		// classification fix-up) — see internal/pfcp/ie.SDFFilter's doc
		// comment for the scoped-down (protocol, remote port) content.
		// Without this, the dedicated bearer's downlink PDR would only be
		// distinguishable from the default bearer's by precedence, which
		// the BPF compiler does not consult (both would compile to the
		// same wildcard DLFilter and collide on one BPF map entry).
		pdiChildren2 = append(pdiChildren2, ie.NewSDFFilter(ie.SDFFilter{Protocol: bearer.Protocol, RemotePort: bearer.RemotePort}))
	}
	createPDR2 := ie.NewCreatePDR(
		ie.NewPDRID(pdrIDDedicatedDownlink),
		ie.NewPrecedence(50), // higher precedence (lower value) than the default bearer's PDR 2 (200) — TS 29.244 §8.2.11: lower value = evaluated first
		ie.NewPDI(pdiChildren2...),
		ie.NewFARID(farIDDedicatedDownlink),
		ie.NewQERID(qerIDDedicated),
	)
	var far2Children []*ie.IE
	far2Children = append(far2Children, ie.NewFARID(farIDDedicatedDownlink))
	if bearer.SGWUplinkFTEID.TEID != 0 && bearer.SGWUplinkFTEID.IPv4.IsValid() {
		far2Children = append(far2Children,
			ie.NewApplyAction(ie.ApplyActionFORW),
			ie.NewForwardingParameters(
				ie.NewDestinationInterface(ie.InterfaceAccess),
				ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, bearer.SGWUplinkFTEID.TEID, bearer.SGWUplinkFTEID.IPv4),
			),
		)
	} else {
		far2Children = append(far2Children, ie.NewApplyAction(ie.ApplyActionDROP))
	}
	createFAR2 := ie.NewCreateFAR(far2Children...)

	qerChildren := []*ie.IE{
		ie.NewQERID(qerIDDedicated),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}),
	}
	if bearer.QoS.HasMBR {
		qerChildren = append(qerChildren, ie.NewMBR(ie.BitRate{UL: bearer.QoS.MBRUL, DL: bearer.QoS.MBRDL}))
	}
	if bearer.QoS.HasGBR {
		qerChildren = append(qerChildren, ie.NewGBR(ie.BitRate{UL: bearer.QoS.GBRUL, DL: bearer.QoS.GBRDL}))
	}
	createQER := ie.NewCreateQER(qerChildren...)

	createdPDRs, err := p.client.AddBearerRules(ctx, bearer.SEID, []*ie.IE{createPDR1, createPDR2}, []*ie.IE{createFAR1, createFAR2}, []*ie.IE{createQER})
	if err != nil {
		return FTEID{}, fmt.Errorf("dataplane: PFCP Session Modification (add bearer): %w", err)
	}
	upfF, err := findCreatedPDRFTEID(createdPDRs, pdrIDDedicatedUplink)
	if err != nil {
		// Roll back: best-effort, same as Provision's own rollback comment.
		_ = p.RemoveBearerRulesBestEffort(ctx, bearer.SEID)
		return FTEID{}, fmt.Errorf("dataplane: %w", err)
	}
	return FTEID{TEID: upfF.TEID, IPv4: upfF.IPv4}, nil
}

// RemoveBearerRulesBestEffort is ProvisionBearer's own rollback helper,
// exported so ReleaseBearer can share it without duplicating the
// Remove PDR/FAR/QER construction.
func (p *PFCPProvisioner) RemoveBearerRulesBestEffort(ctx context.Context, seid uint64) error {
	return p.client.RemoveBearerRules(ctx, seid,
		[]*ie.IE{ie.NewRemovePDR(ie.NewPDRID(pdrIDDedicatedUplink)), ie.NewRemovePDR(ie.NewPDRID(pdrIDDedicatedDownlink))},
		[]*ie.IE{ie.NewRemoveFAR(ie.NewFARID(farIDDedicatedUplink)), ie.NewRemoveFAR(ie.NewFARID(farIDDedicatedDownlink))},
		[]*ie.IE{ie.NewRemoveQER(ie.NewQERID(qerIDDedicated))},
	)
}

// ReleaseBearer removes the dedicated bearer's PDR/FAR/QER from an
// existing PFCP session (Stage B Phase 8).
func (p *PFCPProvisioner) ReleaseBearer(ctx context.Context, seid uint64) error {
	return p.RemoveBearerRulesBestEffort(ctx, seid)
}

// UpdateBearerDownlinkPeer implements Provisioner.UpdateBearerDownlinkPeer
// — see that method's doc comment.
func (p *PFCPProvisioner) UpdateBearerDownlinkPeer(ctx context.Context, seid uint64, sgwUplinkFTEID FTEID) error {
	updateFAR := ie.NewUpdateFAR(
		ie.NewFARID(farIDDedicatedDownlink),
		ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewUpdateForwardingParameters(
			ie.NewDestinationInterface(ie.InterfaceAccess),
			ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sgwUplinkFTEID.TEID, sgwUplinkFTEID.IPv4),
		),
	)
	if err := p.client.ModifySession(ctx, seid, []*ie.IE{updateFAR}); err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (upgrade dedicated bearer downlink FAR): %w", err)
	}
	return nil
}

// UpdateDefaultBearerQoS implements Provisioner.UpdateDefaultBearerQoS —
// see that method's doc comment. Only MBR is settable (qerIDDefault is
// always non-GBR); Gate Status is deliberately never touched here.
func (p *PFCPProvisioner) UpdateDefaultBearerQoS(ctx context.Context, seid uint64, qos SessionQoS) error {
	if !qos.HasMBR {
		return nil
	}
	updateQER := ie.NewUpdateQER(
		ie.NewQERID(qerIDDefault),
		ie.NewMBR(ie.BitRate{UL: qos.MBRUL, DL: qos.MBRDL}),
	)
	if err := p.client.UpdateQER(ctx, seid, updateQER); err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (update default bearer QER): %w", err)
	}
	return nil
}

// urrIDIfCharging returns a single-element []*ie.IE{URR ID} to append to a
// Create PDR's children when sess has charging enabled, or nil otherwise
// (Stage C Phase 10) — Table 7.5.2.2-1's "URR ID" row: C, "This IE shall
// be present if a measurement action shall be applied to packets matching
// this PDR. When present, this IE shall contain the URR IDs to be
// associated to the PDR." (quoted per C18, extracted from
// docs/specs/29244-fa0.docx).
func urrIDIfCharging(sess SessionRef) []*ie.IE {
	if !sess.Charging.Enabled {
		return nil
	}
	return []*ie.IE{ie.NewURRID(urrIDDefault)}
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
