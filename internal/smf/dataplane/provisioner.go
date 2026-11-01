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
	"sort"
	"sync"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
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
	// Online (audit C-4) marks a session under OCS control (a Gy session
	// exists). Its uplink leg is then created on a Traffic Endpoint when
	// the UPF supports PDI optimization, so a Final-Unit-Indication's
	// uplink allow-list can later share the leg's F-TEID (see credit.go).
	Online bool
	// QuotaAction (audit C-4), when set, provisions the quota-action FAR
	// with the URR — a final grant whose Final-Unit-Action is REDIRECT or
	// RESTRICT_ACCESS.
	QuotaAction *QuotaAction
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

// Usage is the UPF-measured volume a Release returns: the sum of the
// Session Deletion Response's Usage Report Volume Measurements, i.e.
// usage since the UPF's last usage report for each URR. HasVolume is
// false when the UPF reported none (no URR provisioned, no dataplane, or
// the deletion failed).
type Usage struct {
	HasVolume                    bool
	TotalBytes, ULBytes, DLBytes uint64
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
	// UplinkPDRID is the PDR ID of this access leg's uplink PDR — the one
	// whose CHOOSE F-TEID is FTEID. Zero means the establishment default
	// (pdrIDUplink). An access handover (audit M-2) adds the new leg's
	// uplink PDR under the other ID, so two legs can coexist in one PFCP
	// session while the old one is released.
	UplinkPDRID uint16
	// TrafficEndpoint (audit C-4) is set when the uplink leg is on a
	// Traffic Endpoint (SessionCharging.Online with a UPF supporting PDI
	// optimization): trafficEndpointFor(UplinkPDRID).
	TrafficEndpoint bool
}

// AccessLegSwitch moves a PDN connection's user plane to a new access leg
// within its existing PFCP session (audit M-2, TS 23.402 §8.6.1.1/
// §8.6.2.1: the IP address, PFCP session and its URR stay; only the access
// side changes).
type AccessLegSwitch struct {
	SEID uint64
	// FromUplinkPDRID is the current leg's uplink PDR ID (Provisioned.
	// UplinkPDRID); the new leg's uplink PDR gets the other ID.
	FromUplinkPDRID uint16
	// PeerUplinkFTEID is the new access peer's user-plane F-TEID (SGW-U
	// S5/S8-U or ePDG S2b-U) — the downlink FAR's new Outer Header
	// Creation target.
	PeerUplinkFTEID FTEID
	// ChargingEnabled links the new uplink PDR to the session's URR, as
	// Provision does for the first one.
	ChargingEnabled bool
	// RemoveDedicatedBearers are the dedicated bearers (slots, with their
	// downlink filter IDs) whose rules are removed in the same request —
	// they belong to the old access (e.g. S5/S8 dedicated bearers when
	// moving to S2b) and would otherwise keep steering their downlink
	// traffic to the old peer.
	RemoveDedicatedBearers []BearerSlot
	// TrafficEndpoint (audit C-4): create the new leg on its own Traffic
	// Endpoint, as the current one is (Provisioned.TrafficEndpoint).
	TrafficEndpoint bool
}

// AccessLeg is a switched-to access leg: the UPF's new uplink F-TEID to
// advertise to the new peer, and the PDR ID that carries it.
type AccessLeg struct {
	FTEID       FTEID
	UplinkPDRID uint16
}

// Provisioner provisions PGW-U-role user-plane state for a session's
// default bearer and returns the S5/S8-U F-TEID to advertise to the SGW.
//
// ProvisionBearer/ModifyBearer/ReleaseBearer (Stage B Phase 8; any number
// of bearers since audit M-15) provision, change and release dedicated
// bearers' PDR/FAR/QER within an *already-established* PFCP session (via
// PFCP Session Modification, TS 29.244 §7.5.4/§7.5.5), not a new session
// — each bearer in its own rule slot (see bearerULPDRID & co.).
type Provisioner interface {
	Provision(ctx context.Context, sess SessionRef) (Provisioned, error)
	// Release deletes the session's user-plane state and returns the
	// usage the UPF measured since its last usage report (the PFCP
	// Session Deletion Response's Usage Reports) — the final usage a Gy
	// CCR-T reports.
	Release(ctx context.Context, sess SessionRef, p Provisioned) Usage
	// RenewVolumeQuota re-arms URR urrID of the session addressed by
	// seid with a new Volume Threshold and Volume Quota of quotaBytes —
	// after a usage report, with the OCS's grant or (no Gy session) the
	// APN's local quota. Threshold and quota are always sent together:
	// TS 29.244 Rel-15 §5.2.2.2.1 only reports at the threshold when one
	// is provisioned, so leaving the old threshold in place with a smaller
	// quota would stop forwarding with no further report.
	RenewVolumeQuota(ctx context.Context, seid uint64, urrID uint32, quotaBytes uint64) error
	// ProvisionBearer adds one dedicated bearer's rules in its slot and
	// returns the UPF's uplink F-TEID for it (audit M-15: any number of
	// bearers, each in its own slot).
	ProvisionBearer(ctx context.Context, bearer BearerRules) (FTEID, error)
	// ModifyBearer adds and removes a dedicated bearer's downlink packet
	// filters and updates its QER, in one PFCP Session Modification (a
	// TFT/QoS change from bearer binding, audit M-15).
	ModifyBearer(ctx context.Context, change BearerChange) error
	// ReleaseBearer removes the rules of the given dedicated bearers.
	ReleaseBearer(ctx context.Context, seid uint64, bearers ...BearerSlot) error
	// UpdateBearerDownlinkPeer upgrades a dedicated bearer's downlink FAR
	// from its provisional DROP (set at ProvisionBearer time, since the
	// SGW-U's F-TEID for this bearer is not known until the Create Bearer
	// Response arrives) to FORW toward sgwUplinkFTEID, with the bearer's
	// transport marking. The default bearer's analogous upgrade arrives
	// via Modify Bearer (audit M-1, UpdateDownlinkPeers).
	UpdateBearerDownlinkPeer(ctx context.Context, seid uint64, slot uint8, sgwUplinkFTEID FTEID, marking Marking) error
	// UpdateDownlinkPeers points the default and/or dedicated bearer's
	// downlink FAR at a new SGW-U F-TEID, in one PFCP Session Modification
	// the UPF applies atomically — a Modify Bearer Request after an SGW
	// relocation (audit M-1, TS 29.274 Table 7.2.7-2 "S5/8-U SGW F-TEID").
	UpdateDownlinkPeers(ctx context.Context, u DownlinkPeerUpdate) error
	// UpdateDefaultBearerQoS re-provisions the session's APN-AMBR QER
	// (audit M-3: a PCRF-authorized APN-AMBR change, after the access
	// accepted it) via PFCP Update QER. Only MBR is settable here — Gate
	// Status re-provisioning is not triggered by anything in this
	// project's scope yet.
	UpdateDefaultBearerQoS(ctx context.Context, seid uint64, qos SessionQoS) error
	// SwitchAccessLeg adds the new access leg's uplink PDR and points the
	// downlink FAR at the new peer, in one PFCP Session Modification (see
	// AccessLegSwitch). The old leg's uplink PDR stays until
	// RemoveAccessLeg, so uplink still in flight on the old access is
	// forwarded.
	SwitchAccessLeg(ctx context.Context, sw AccessLegSwitch) (AccessLeg, error)
	// Forget frees what a Provisioned holds on the SMF side without any
	// PFCP request, for a session whose UPF state is already gone (audit
	// M-8 with H-1's UPF loss).
	Forget(p Provisioned)
	// RemoveAccessLeg removes an access leg's uplink PDR once the old
	// access has been released — with trafficEndpoint, its Traffic
	// Endpoint, which also removes the PDRs on it (audit C-4).
	RemoveAccessLeg(ctx context.Context, seid uint64, uplinkPDRID uint16, trafficEndpoint bool) error
	// ChangeCredit applies an online charging change (audit C-4, see
	// credit.go) and returns the allow-list it installed.
	ChangeCredit(ctx context.Context, c CreditChange) (AllowList, error)
	// SupportsFinalUnitActions reports whether the UPF can enforce
	// RESTRICT_ACCESS (and, with redirect, REDIRECT) — see credit.go.
	SupportsFinalUnitActions(redirect bool) bool
}

// BearerRules is what a Provisioner needs to provision one dedicated
// bearer's user-plane state within an existing PFCP session (Stage B
// Phase 8; audit M-15).
type BearerRules struct {
	SEID uint64 // the session's existing UPF SEID (Provisioned.SEID)
	// Slot (1-15) selects the bearer's rule IDs (see bearerULPDRID & co.).
	Slot   uint8
	UEIP   netip.Addr // IPv4, if the session has one
	UEIPv6 netip.Addr // IPv6, if the session has one (audit M-15)
	// NetworkInstance is the APN's (Table 7.5.2.3-2), as for the default
	// bearer's uplink FAR.
	NetworkInstance string
	// GBR selects the QER: a GBR bearer is policed by its own QER (bearer
	// MBR, with its GBR — TS 29.244 Table 7.5.2.5-1: "the bearer MBR, for a
	// QER that is referenced by all the PDRs of a bearer"); a non-GBR one
	// by the session's APN-AMBR QER ("the APN-AMBR, for a QER that is
	// referenced by all the PDRs of the non-GBR bearers of a PDN
	// connection").
	GBR bool
	QoS DedicatedBearerQoS
	// Marking is the bearer QCI's transport marking (internal/smf/policy
	// DSCPForQCI), applied once the downlink FAR forwards.
	Marking Marking
	// DownlinkFilters are the bearer's TFT packet filters that apply to
	// downlink traffic, each a downlink PDR with an SDF Filter (TS 29.244
	// §8.2.5).
	DownlinkFilters []BearerFilter
}

// BearerSlot names one provisioned dedicated bearer — its slot, whether
// it has its own (GBR) QER, and its downlink filter IDs — so its rules
// can be removed exactly.
type BearerSlot struct {
	Slot      uint8
	GBR       bool
	FilterIDs []uint8
}

// BearerFilter is one dedicated-bearer downlink packet filter: its TFT
// packet filter identifier (1-15, part of the PDR ID), the PDR precedence
// (TS 29.244 §8.2.11: "lower values indicating higher precedence" — the
// TFT evaluation precedence, which orders the same way) and the SDF
// Filter.
type BearerFilter struct {
	ID         uint8
	Precedence uint32
	SDF        ie.SDFFilter
}

// Marking is a transport-level DSCP (TS 29.244 §8.2.12), when Set.
type Marking struct {
	Set  bool
	DSCP uint8
}

// BearerChange is a TFT/QoS change of a provisioned dedicated bearer
// (audit M-15).
type BearerChange struct {
	SEID            uint64
	Slot            uint8
	UEIP, UEIPv6    netip.Addr
	GBR             bool
	AddFilters      []BearerFilter
	RemoveFilterIDs []uint8
	// QoS, when non-nil, is the GBR bearer's new MBR/GBR.
	QoS *DedicatedBearerQoS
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

	mu          sync.Mutex
	renewals    []QuotaRenewal
	finalUsage  Usage
	switches    []AccessLegSwitch
	removedLegs []RemovedLeg
	releases    int

	creditChanges      []CreditChange
	noFinalUnitActions bool
	provisions         []SessionRef
	forgets            int
	downlinkUpdates    []DownlinkPeerUpdate
	downlinkUpdateErr  error
	bearers            map[uint8]*StubBearer
	bearerReleases     int
	bearerErr          error
	ambrUpdates        []SessionQoS
}

// NewStubProvisioner creates a StubProvisioner that hands out F-TEIDs
// pointing at upfAddr.
func NewStubProvisioner(upfAddr netip.Addr) *StubProvisioner {
	return &StubProvisioner{upfAddr: upfAddr, teids: teid.NewAllocator(), seids: seid.NewAllocator()}
}

func (s *StubProvisioner) Provision(_ context.Context, ref SessionRef) (Provisioned, error) {
	s.mu.Lock()
	s.provisions = append(s.provisions, ref)
	s.mu.Unlock()
	t, err := s.teids.Alloc()
	if err != nil {
		return Provisioned{}, fmt.Errorf("dataplane: stub TEID allocation: %w", err)
	}
	sd, err := s.seids.Alloc()
	if err != nil {
		s.teids.Free(t)
		return Provisioned{}, fmt.Errorf("dataplane: stub SEID allocation: %w", err)
	}
	// CPSEID reuses the stub's SEID so usage reports (keyed by CP-SEID,
	// session.Manager.GetByCPSEID) can be correlated in tests.
	return Provisioned{FTEID: FTEID{TEID: t, IPv4: s.upfAddr}, SEID: sd, CPSEID: sd, UplinkPDRID: pdrIDUplink,
		TrafficEndpoint: ref.Charging.Online && !s.noFinalUnitActions}, nil
}

// Provisions returns the SessionRefs Provision was called with.
func (s *StubProvisioner) Provisions() []SessionRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SessionRef(nil), s.provisions...)
}

func (s *StubProvisioner) Release(_ context.Context, _ SessionRef, p Provisioned) Usage {
	s.teids.Free(p.FTEID.TEID)
	s.seids.Free(p.SEID)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releases++
	return s.finalUsage
}

// Releases returns how many times Release was called.
func (s *StubProvisioner) Releases() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releases
}

// RenewVolumeQuota records the renewal (see Renewals) and succeeds.
func (s *StubProvisioner) RenewVolumeQuota(_ context.Context, seid uint64, urrID uint32, quotaBytes uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewals = append(s.renewals, QuotaRenewal{SEID: seid, URRID: urrID, QuotaBytes: quotaBytes})
	return nil
}

// QuotaRenewal is one RenewVolumeQuota call recorded by StubProvisioner.
type QuotaRenewal struct {
	SEID       uint64
	URRID      uint32
	QuotaBytes uint64
}

// Renewals returns the RenewVolumeQuota calls made so far.
func (s *StubProvisioner) Renewals() []QuotaRenewal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]QuotaRenewal(nil), s.renewals...)
}

// SetFinalUsage sets the Usage every subsequent Release returns.
func (s *StubProvisioner) SetFinalUsage(u Usage) {
	s.mu.Lock()
	s.finalUsage = u
	s.mu.Unlock()
}

// StubBearer is a dedicated bearer the stub holds (audit M-15 tests).
type StubBearer struct {
	Rules   BearerRules
	Filters map[uint8]BearerFilter
	Peer    FTEID
	Marking Marking
}

func (s *StubProvisioner) ProvisionBearer(_ context.Context, b BearerRules) (FTEID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bearerErr != nil {
		return FTEID{}, s.bearerErr
	}
	if s.bearers == nil {
		s.bearers = map[uint8]*StubBearer{}
	}
	if _, dup := s.bearers[b.Slot]; dup || b.Slot == 0 || b.Slot > 15 {
		return FTEID{}, fmt.Errorf("dataplane: stub: slot %d in use or invalid", b.Slot)
	}
	t, err := s.teids.Alloc()
	if err != nil {
		return FTEID{}, fmt.Errorf("dataplane: stub bearer TEID allocation: %w", err)
	}
	sb := &StubBearer{Rules: b, Filters: map[uint8]BearerFilter{}}
	for _, f := range b.DownlinkFilters {
		sb.Filters[f.ID] = f
	}
	s.bearers[b.Slot] = sb
	return FTEID{TEID: t, IPv4: s.upfAddr}, nil
}

// ModifyBearer applies c to the stub's bearer.
func (s *StubProvisioner) ModifyBearer(_ context.Context, c BearerChange) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bearerErr != nil {
		return s.bearerErr
	}
	sb := s.bearers[c.Slot]
	if sb == nil {
		return fmt.Errorf("dataplane: stub: no bearer in slot %d", c.Slot)
	}
	for _, id := range c.RemoveFilterIDs {
		delete(sb.Filters, id)
	}
	for _, f := range c.AddFilters {
		sb.Filters[f.ID] = f
	}
	if c.QoS != nil {
		sb.Rules.QoS = *c.QoS
	}
	return nil
}

func (s *StubProvisioner) ReleaseBearer(_ context.Context, _ uint64, bearers ...BearerSlot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range bearers {
		delete(s.bearers, b.Slot)
	}
	s.bearerReleases += len(bearers)
	return nil
}

func (s *StubProvisioner) UpdateBearerDownlinkPeer(_ context.Context, _ uint64, slot uint8, peer FTEID, m Marking) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sb := s.bearers[slot]; sb != nil {
		sb.Peer, sb.Marking = peer, m
	}
	return nil
}

// Bearers returns copies of the dedicated bearers the stub holds, by slot.
func (s *StubProvisioner) Bearers() map[uint8]StubBearer {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[uint8]StubBearer, len(s.bearers))
	for slot, b := range s.bearers {
		cp := *b
		cp.Filters = make(map[uint8]BearerFilter, len(b.Filters))
		for id, f := range b.Filters {
			cp.Filters[id] = f
		}
		out[slot] = cp
	}
	return out
}

// BearerReleases is how many bearers ReleaseBearer removed.
func (s *StubProvisioner) BearerReleases() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bearerReleases
}

// FailBearers makes ProvisionBearer and ModifyBearer fail with err (nil:
// stop failing).
func (s *StubProvisioner) FailBearers(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bearerErr = err
}

// UpdateDownlinkPeers records the call (see DownlinkPeerUpdates), or
// fails with the error set by FailDownlinkPeerUpdates.
func (s *StubProvisioner) UpdateDownlinkPeers(_ context.Context, u DownlinkPeerUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.downlinkUpdateErr != nil {
		return s.downlinkUpdateErr
	}
	s.downlinkUpdates = append(s.downlinkUpdates, u)
	return nil
}

// DownlinkPeerUpdates returns the UpdateDownlinkPeers calls made so far.
func (s *StubProvisioner) DownlinkPeerUpdates() []DownlinkPeerUpdate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]DownlinkPeerUpdate(nil), s.downlinkUpdates...)
}

// FailDownlinkPeerUpdates makes later UpdateDownlinkPeers calls fail with
// err (nil restores success).
func (s *StubProvisioner) FailDownlinkPeerUpdates(err error) {
	s.mu.Lock()
	s.downlinkUpdateErr = err
	s.mu.Unlock()
}

// UpdateDefaultBearerQoS records the call (see APNAMBRUpdates).
func (s *StubProvisioner) UpdateDefaultBearerQoS(_ context.Context, _ uint64, q SessionQoS) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ambrUpdates = append(s.ambrUpdates, q)
	return nil
}

// APNAMBRUpdates returns UpdateDefaultBearerQoS's calls.
func (s *StubProvisioner) APNAMBRUpdates() []SessionQoS {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SessionQoS(nil), s.ambrUpdates...)
}

// SwitchAccessLeg allocates a new uplink F-TEID and records the call (see
// Switches).
func (s *StubProvisioner) SwitchAccessLeg(_ context.Context, sw AccessLegSwitch) (AccessLeg, error) {
	t, err := s.teids.Alloc()
	if err != nil {
		return AccessLeg{}, fmt.Errorf("dataplane: stub TEID allocation: %w", err)
	}
	s.mu.Lock()
	s.switches = append(s.switches, sw)
	for _, b := range sw.RemoveDedicatedBearers {
		delete(s.bearers, b.Slot)
	}
	s.mu.Unlock()
	return AccessLeg{FTEID: FTEID{TEID: t, IPv4: s.upfAddr}, UplinkPDRID: otherUplinkPDRID(sw.FromUplinkPDRID)}, nil
}

// RemoveAccessLeg records the call (see RemovedLegs).
func (s *StubProvisioner) RemoveAccessLeg(_ context.Context, seid uint64, uplinkPDRID uint16, _ bool) error {
	s.mu.Lock()
	s.removedLegs = append(s.removedLegs, RemovedLeg{SEID: seid, UplinkPDRID: uplinkPDRID})
	s.mu.Unlock()
	return nil
}

// RemovedLeg is one RemoveAccessLeg call recorded by StubProvisioner.
type RemovedLeg struct {
	SEID        uint64
	UplinkPDRID uint16
}

// Switches returns the SwitchAccessLeg calls made so far.
func (s *StubProvisioner) Switches() []AccessLegSwitch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AccessLegSwitch(nil), s.switches...)
}

// RemovedLegs returns the RemoveAccessLeg calls made so far.
func (s *StubProvisioner) RemovedLegs() []RemovedLeg {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RemovedLeg(nil), s.removedLegs...)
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
// Action=DROP (provisional) — a later Modify Bearer Request carrying the
// S5/8-U SGW F-TEID upgrades it to FORW (audit M-1, UpdateDownlinkPeers;
// the QCI's Transport Level Marking is not added then, audit L-16).
type PFCPProvisioner struct {
	client  *pfcpclient.Client
	cpSEIDs *seid.Allocator

	// pending is the PFCP Session Deletions the UPF has not confirmed
	// (audit M-8, release.go).
	pendingMu sync.Mutex
	pending   []pendingDeletion
}

// NewPFCPProvisioner creates a PFCPProvisioner backed by client.
func NewPFCPProvisioner(client *pfcpclient.Client) *PFCPProvisioner {
	return &PFCPProvisioner{client: client, cpSEIDs: seid.NewAllocator()}
}

const (
	pdrIDUplink   uint16 = 1
	pdrIDDownlink uint16 = 2
	// pdrIDUplinkAlt is the second access leg's uplink PDR during an
	// access handover (audit M-2); legs alternate between pdrIDUplink and
	// this, so it must not collide with any other PDR ID below.
	pdrIDUplinkAlt uint16 = 5
	farIDUplink    uint32 = 1
	farIDDownlink  uint32 = 2
	// qerIDDefault is this session's APN-AMBR QER (audit M-3): referenced
	// by the default bearer's PDRs and every non-GBR dedicated bearer's.
	qerIDDefault uint32 = 1
	// urrIDDefault is this session's default-bearer URR (Stage C Phase
	// 10) — referenced by both the uplink and downlink PDR so a single
	// URR's Volume Measurement reports combined UL+DL usage, matching TS
	// 29.244's own example flows (§Annex A) where one URR covers both
	// directions of a bearer.
	urrIDDefault uint32 = 1
)

func (p *PFCPProvisioner) Provision(ctx context.Context, sess SessionRef) (Provisioned, error) {
	cpSEID, err := p.cpSEIDs.Alloc()
	if err != nil {
		return Provisioned{}, fmt.Errorf("dataplane: CP SEID allocation: %w", err)
	}

	// Audit C-4: an online-charged session's uplink leg goes on a Traffic
	// Endpoint (TS 29.244 §5.2.1A.2), so a later allow-list can share its
	// F-TEID — see credit.go.
	var extra []*ie.IE
	useTE := sess.Charging.Online && p.client.UPFeatures()&ie.UPFunctionFeaturesPDIU != 0
	uplinkPDI := ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose())
	if useTE {
		extra = append(extra, ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(trafficEndpointUplink), ie.NewFTEIDChoose()))
		uplinkPDI = ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewTrafficEndpointID(trafficEndpointUplink))
	}
	pdr1Children := []*ie.IE{
		ie.NewPDRID(pdrIDUplink),
		ie.NewPrecedence(100),
		uplinkPDI,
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

	var createURRs, createFARs []*ie.IE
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
		urrChildren := []*ie.IE{
			ie.NewURRID(urrIDDefault),
			ie.NewMeasurementMethodVolume(),
			ie.NewReportingTriggersVolume(),
			ie.NewVolumeThreshold(quota),
			ie.NewVolumeQuota(quota),
		}
		if qa := sess.Charging.QuotaAction; qa != nil {
			// Audit C-4, Table 7.5.2.4-1: "FAR ID for Quota Action | C |
			// This IE may be present if the Volume Quota IE ... is
			// provisioned in the URR and the UP Function indicated
			// support of the Quota Action feature."
			if p.client.UPFeatures()&ie.UPFunctionFeaturesQUOAC == 0 {
				p.cpSEIDs.Free(cpSEID)
				return Provisioned{}, fmt.Errorf("dataplane: the UPF does not support the Quota Action feature (QUOAC)")
			}
			urrChildren = append(urrChildren, ie.NewFARID(farIDQuotaAction))
			createFARs = append(createFARs, quotaActionFAR(*qa, false))
		}
		createURRs = append(createURRs, ie.NewCreateURR(urrChildren...))
	}
	return p.establish(ctx, cpSEID, []*ie.IE{createPDR1, createPDR2}, append([]*ie.IE{createFAR1, createFAR2}, createFARs...), []*ie.IE{createQER}, createURRs, extra, useTE)
}

// establish sends the Session Establishment Request and extracts the
// uplink F-TEID — from the Created Traffic Endpoint when the uplink leg is
// on one (audit C-4), else from the Created PDR.
func (p *PFCPProvisioner) establish(ctx context.Context, cpSEID uint64, pdrs, fars, qers, urrs, extra []*ie.IE, useTE bool) (Provisioned, error) {
	result, err := p.client.EstablishSession(ctx, cpSEID, pdrs, fars, qers, urrs, extra...)
	if err != nil {
		p.cpSEIDs.Free(cpSEID)
		return Provisioned{}, fmt.Errorf("dataplane: PFCP Session Establishment: %w", err)
	}

	var upfF ie.FTEIDValue
	if useTE {
		upfF, err = findCreatedTrafficEndpointFTEID(result.CreatedTrafficEndpoints, trafficEndpointUplink)
	} else {
		upfF, err = findCreatedPDRFTEID(result.CreatedPDRs, pdrIDUplink)
	}
	if err != nil {
		// Roll back: the UPF did create a session, but without a usable
		// uplink TEID this session is useless — delete it rather than
		// leaking UPF state.
		_, _ = p.deleteSession(ctx, result.UPSEID, cpSEID)
		return Provisioned{}, fmt.Errorf("dataplane: %w", err)
	}

	return Provisioned{FTEID: FTEID{TEID: upfF.TEID, IPv4: upfF.IPv4}, SEID: result.UPSEID, CPSEID: cpSEID, UplinkPDRID: pdrIDUplink, TrafficEndpoint: useTE}, nil
}

func (p *PFCPProvisioner) Release(ctx context.Context, _ SessionRef, prov Provisioned) Usage {
	reports, err := p.deleteSession(ctx, prov.SEID, prov.CPSEID)
	if err != nil {
		return Usage{}
	}
	return usageFromReports(reports)
}

// usageFromReports sums the Volume Measurements of a Session Deletion
// Response's Usage Reports (Table 7.5.7.2-1: Volume Measurement C, "shall
// be present if a volume needs to be reported"). Malformed reports are
// skipped rather than failing the release.
func usageFromReports(reports []*ie.IE) Usage {
	var u Usage
	for _, r := range reports {
		children, err := r.Children()
		if err != nil {
			continue
		}
		vm := ie.Find(children, ie.TypeVolumeMeasurement)
		if vm == nil {
			continue
		}
		v, err := vm.VolumeMeasurementValue()
		if err != nil {
			continue
		}
		u.HasVolume = true
		u.TotalBytes += v.Total
		u.ULBytes += v.UL
		u.DLBytes += v.DL
	}
	return u
}

// RenewVolumeQuota sends an Update URR carrying both Volume Threshold and
// Volume Quota (see Provisioner.RenewVolumeQuota), TS 29.244 Rel-15 Table
// 7.5.4.4.
func (p *PFCPProvisioner) RenewVolumeQuota(ctx context.Context, seid uint64, urrID uint32, quotaBytes uint64) error {
	v := ie.Volume{HasTotal: true, Total: quotaBytes}
	upd := ie.NewUpdateURR(ie.NewURRID(urrID), ie.NewVolumeThreshold(v), ie.NewVolumeQuota(v))
	if err := p.client.UpdateURR(ctx, seid, upd); err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (renew URR %d quota): %w", urrID, err)
	}
	return nil
}

// Per-bearer rule IDs (audit M-15): a dedicated bearer in slot s (1-15)
// has uplink PDR and FAR 0x100+s, downlink FAR 0x200+s, its own QER
// 0x100+s when GBR, and one downlink PDR 0x1000+s*16+f per downlink
// packet filter f (1-15). None collides with the default bearer's IDs
// (1, 2, 5) or the quota-action FAR. This project's own allocation, not
// spec values.
func bearerULPDRID(slot uint8) uint16           { return 0x100 + uint16(slot) }
func bearerDLPDRID(slot, filterID uint8) uint16 { return 0x1000 + uint16(slot)<<4 + uint16(filterID) }
func bearerULFARID(slot uint8) uint32           { return 0x100 + uint32(slot) }
func bearerDLFARID(slot uint8) uint32           { return 0x200 + uint32(slot) }
func bearerQERID(slot uint8) uint32             { return 0x100 + uint32(slot) }
func bearerQERIDs(slot uint8, gbr bool) *ie.IE {
	if gbr {
		return ie.NewQERID(bearerQERID(slot))
	}
	return ie.NewQERID(qerIDDefault) // the APN-AMBR QER
}

// bearerQER builds a GBR bearer's Create QER content.
func bearerQER(slot uint8, qos DedicatedBearerQoS) []*ie.IE {
	c := []*ie.IE{
		ie.NewQERID(bearerQERID(slot)),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}),
	}
	if qos.HasMBR {
		c = append(c, ie.NewMBR(ie.BitRate{UL: qos.MBRUL, DL: qos.MBRDL}))
	}
	if qos.HasGBR {
		// Table 7.5.2.5-1: GBR "shall be present if a GBR has been
		// authorized for the QER".
		c = append(c, ie.NewGBR(ie.BitRate{UL: qos.GBRUL, DL: qos.GBRDL}))
	}
	return c
}

// bearerDLPDR builds one downlink filter PDR of a dedicated bearer: PDI
// {Source Interface Core, the UE's address(es) — IPv4 and/or IPv6, audit
// M-15 — and the SDF Filter}, the bearer's downlink FAR and QER.
func bearerDLPDR(slot uint8, ueIP, ueIPv6 netip.Addr, gbr bool, f BearerFilter) *ie.IE {
	return ie.NewCreatePDR(
		ie.NewPDRID(bearerDLPDRID(slot, f.ID)),
		ie.NewPrecedence(f.Precedence),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ueIPAddressDestIE(ueIP, ueIPv6), ie.NewSDFFilter(f.SDF)),
		ie.NewFARID(bearerDLFARID(slot)),
		bearerQERIDs(slot, gbr),
	)
}

// ProvisionBearer adds one dedicated bearer's rules to an
// already-established PFCP session via Session Modification (Stage B
// Phase 8, TS 29.244 §7.5.4/§7.5.5; audit M-15): an uplink CHOOSE-F-TEID
// PDR with its forward-to-core FAR, one downlink PDR per downlink packet
// filter with a downlink FAR (DROP until UpdateBearerDownlinkPeer gives
// it the SGW-U's F-TEID), and — for a GBR bearer — the bearer's QER.
func (p *PFCPProvisioner) ProvisionBearer(ctx context.Context, b BearerRules) (FTEID, error) {
	if b.Slot == 0 || b.Slot > 15 {
		return FTEID{}, fmt.Errorf("dataplane: dedicated bearer slot %d out of range", b.Slot)
	}
	pdrs := []*ie.IE{ie.NewCreatePDR(
		ie.NewPDRID(bearerULPDRID(b.Slot)),
		ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4),
		ie.NewFARID(bearerULFARID(b.Slot)),
		bearerQERIDs(b.Slot, b.GBR),
	)}
	for _, f := range b.DownlinkFilters {
		pdrs = append(pdrs, bearerDLPDR(b.Slot, b.UEIP, b.UEIPv6, b.GBR, f))
	}
	fwdParams1 := []*ie.IE{ie.NewDestinationInterface(ie.InterfaceCore)}
	if b.NetworkInstance != "" {
		fwdParams1 = append(fwdParams1, ie.NewNetworkInstance(b.NetworkInstance))
	}
	fars := []*ie.IE{
		ie.NewCreateFAR(ie.NewFARID(bearerULFARID(b.Slot)), ie.NewApplyAction(ie.ApplyActionFORW), ie.NewForwardingParameters(fwdParams1...)),
		ie.NewCreateFAR(ie.NewFARID(bearerDLFARID(b.Slot)), ie.NewApplyAction(ie.ApplyActionDROP)),
	}
	var qers []*ie.IE
	if b.GBR {
		qers = append(qers, ie.NewCreateQER(bearerQER(b.Slot, b.QoS)...))
	}
	createdPDRs, err := p.client.AddBearerRules(ctx, b.SEID, pdrs, fars, qers)
	if err != nil {
		return FTEID{}, fmt.Errorf("dataplane: PFCP Session Modification (add bearer): %w", err)
	}
	upfF, err := findCreatedPDRFTEID(createdPDRs, bearerULPDRID(b.Slot))
	if err != nil {
		_ = p.ReleaseBearer(ctx, b.SEID, BearerSlot{Slot: b.Slot, GBR: b.GBR, FilterIDs: filterIDs(b.DownlinkFilters)})
		return FTEID{}, fmt.Errorf("dataplane: %w", err)
	}
	return FTEID{TEID: upfF.TEID, IPv4: upfF.IPv4}, nil
}

func filterIDs(fs []BearerFilter) []uint8 {
	ids := make([]uint8, len(fs))
	for i, f := range fs {
		ids[i] = f.ID
	}
	return ids
}

// ModifyBearer implements Provisioner.ModifyBearer: Create PDR for each
// added downlink filter, Remove PDR for each removed one and Update QER
// for a GBR bearer's new MBR/GBR, in one Session Modification (TS 29.244
// Table 7.5.4.1-1), which the UPF applies atomically (audit H-3).
func (p *PFCPProvisioner) ModifyBearer(ctx context.Context, c BearerChange) error {
	var params message.SessionModificationRequestParams
	for _, f := range c.AddFilters {
		params.CreatePDRs = append(params.CreatePDRs, bearerDLPDR(c.Slot, c.UEIP, c.UEIPv6, c.GBR, f))
	}
	for _, id := range c.RemoveFilterIDs {
		params.RemovePDRs = append(params.RemovePDRs, ie.NewRemovePDR(ie.NewPDRID(bearerDLPDRID(c.Slot, id))))
	}
	if c.QoS != nil && c.GBR {
		params.UpdateQERs = append(params.UpdateQERs, ie.NewUpdateQER(bearerQER(c.Slot, *c.QoS)...))
	}
	if len(params.CreatePDRs)+len(params.RemovePDRs)+len(params.UpdateQERs) == 0 {
		return nil
	}
	if _, err := p.client.ModifySessionFull(ctx, c.SEID, params); err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (modify bearer): %w", err)
	}
	return nil
}

// bearerRemoval returns the Remove PDR/FAR/QER IEs for b's rules.
func bearerRemoval(b BearerSlot) (pdrs, fars, qers []*ie.IE) {
	pdrs = append(pdrs, ie.NewRemovePDR(ie.NewPDRID(bearerULPDRID(b.Slot))))
	for _, f := range b.FilterIDs {
		pdrs = append(pdrs, ie.NewRemovePDR(ie.NewPDRID(bearerDLPDRID(b.Slot, f))))
	}
	fars = append(fars, ie.NewRemoveFAR(ie.NewFARID(bearerULFARID(b.Slot))), ie.NewRemoveFAR(ie.NewFARID(bearerDLFARID(b.Slot))))
	if b.GBR {
		qers = append(qers, ie.NewRemoveQER(ie.NewQERID(bearerQERID(b.Slot))))
	}
	return pdrs, fars, qers
}

// ReleaseBearer removes the given dedicated bearers' rules (uplink PDR and
// FAR, downlink filter PDRs and FAR, the GBR bearer QER) in one Session
// Modification.
func (p *PFCPProvisioner) ReleaseBearer(ctx context.Context, seid uint64, bearers ...BearerSlot) error {
	if len(bearers) == 0 {
		return nil
	}
	var pdrs, fars, qers []*ie.IE
	for _, b := range bearers {
		bp, bf, bq := bearerRemoval(b)
		pdrs, fars, qers = append(pdrs, bp...), append(fars, bf...), append(qers, bq...)
	}
	return p.client.RemoveBearerRules(ctx, seid, pdrs, fars, qers)
}

// UpdateBearerDownlinkPeer implements Provisioner.UpdateBearerDownlinkPeer
// — see that method's doc comment. The FAR was created DROP with no
// Forwarding Parameters, so the Transport Level Marking goes in the
// Update Forwarding Parameters now (Table 7.5.4.3-2), unlike the default
// bearer's Modify Bearer upgrade (audit L-16).
func (p *PFCPProvisioner) UpdateBearerDownlinkPeer(ctx context.Context, seid uint64, slot uint8, sgwUplinkFTEID FTEID, m Marking) error {
	fwd := []*ie.IE{
		ie.NewDestinationInterface(ie.InterfaceAccess),
		ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sgwUplinkFTEID.TEID, sgwUplinkFTEID.IPv4),
	}
	if m.Set {
		fwd = append(fwd, ie.NewTransportLevelMarking(m.DSCP))
	}
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(bearerDLFARID(slot)), ie.NewApplyAction(ie.ApplyActionFORW), ie.NewUpdateForwardingParameters(fwd...))
	if err := p.client.ModifySession(ctx, seid, []*ie.IE{updateFAR}); err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (upgrade dedicated bearer downlink FAR): %w", err)
	}
	return nil
}

// DownlinkPeerUpdate is one UpdateDownlinkPeers request: the PFCP session
// and the new SGW-U F-TEID of each bearer that moved (nil/absent =
// unchanged). Dedicated is keyed by bearer slot (audit M-15).
type DownlinkPeerUpdate struct {
	SEID      uint64
	Default   *FTEID
	Dedicated map[uint8]FTEID
}

// UpdateDownlinkPeers implements Provisioner.UpdateDownlinkPeers: Update
// FAR 2 (default bearer downlink) and/or each moved dedicated bearer's
// downlink FAR with FORW and Update Forwarding Parameters{Destination Interface=Access,
// Outer Header Creation} — TS 29.244 Rel-15 Table 7.5.4.3-1; fields not
// sent, such as Transport Level Marking, keep their values. The same IEs
// SwitchAccessLeg and UpdateBearerDownlinkPeer send, in one request.
func (p *PFCPProvisioner) UpdateDownlinkPeers(ctx context.Context, u DownlinkPeerUpdate) error {
	type move struct {
		farID uint32
		peer  *FTEID
	}
	moves := []move{{farIDDownlink, u.Default}}
	slots := make([]int, 0, len(u.Dedicated))
	for s := range u.Dedicated {
		slots = append(slots, int(s))
	}
	sort.Ints(slots)
	for _, s := range slots {
		f := u.Dedicated[uint8(s)]
		moves = append(moves, move{bearerDLFARID(uint8(s)), &f})
	}
	var fars []*ie.IE
	for _, b := range moves {
		if b.peer == nil {
			continue
		}
		fars = append(fars, ie.NewUpdateFAR(
			ie.NewFARID(b.farID),
			ie.NewApplyAction(ie.ApplyActionFORW),
			ie.NewUpdateForwardingParameters(
				ie.NewDestinationInterface(ie.InterfaceAccess),
				ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, b.peer.TEID, b.peer.IPv4),
			),
		))
	}
	if len(fars) == 0 {
		return nil
	}
	if err := p.client.ModifySession(ctx, u.SEID, fars); err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (SGW-U relocation): %w", err)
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

// otherUplinkPDRID is the uplink PDR ID a new access leg gets: the one the
// current leg (from; 0 = the establishment default) does not use.
func otherUplinkPDRID(from uint16) uint16 {
	if from == pdrIDUplinkAlt {
		return pdrIDUplink
	}
	return pdrIDUplinkAlt
}

// SwitchAccessLeg implements Provisioner.SwitchAccessLeg as one PFCP
// Session Modification (TS 29.244 Rel-15 Table 7.5.4.1-1), which the UPF
// applies atomically:
//   - Create PDR (the new leg's uplink): the same shape as Provision's
//     PDR 1 — PDI{Source Interface=Access, F-TEID=CHOOSE}, Outer Header
//     Removal, the shared uplink FAR/QER, and the session's URR when
//     charging is on, so usage stays on the one URR across the handover.
//   - Update FAR 2 (downlink): FORW with Outer Header Creation toward the
//     new peer (Table 7.5.4.3-1 Update Forwarding Parameters; fields not
//     sent, such as Transport Level Marking, keep their values), or DROP
//     if the new peer gave no user-plane F-TEID.
//   - Remove PDR/FAR/QER for the dedicated bearers when asked.
func (p *PFCPProvisioner) SwitchAccessLeg(ctx context.Context, sw AccessLegSwitch) (AccessLeg, error) {
	newID := otherUplinkPDRID(sw.FromUplinkPDRID)
	uplinkPDI := ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose())
	var createTE []*ie.IE
	if sw.TrafficEndpoint {
		// Audit C-4: the new leg on its own Traffic Endpoint, as the old
		// one is (see credit.go).
		te := trafficEndpointFor(newID)
		createTE = []*ie.IE{ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(te), ie.NewFTEIDChoose())}
		uplinkPDI = ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewTrafficEndpointID(te))
	}
	pdrChildren := []*ie.IE{
		ie.NewPDRID(newID),
		ie.NewPrecedence(100),
		uplinkPDI,
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4),
		ie.NewFARID(farIDUplink),
		ie.NewQERID(qerIDDefault),
	}
	if sw.ChargingEnabled {
		pdrChildren = append(pdrChildren, ie.NewURRID(urrIDDefault))
	}
	var updateFAR *ie.IE
	if sw.PeerUplinkFTEID.TEID != 0 && sw.PeerUplinkFTEID.IPv4.IsValid() {
		updateFAR = ie.NewUpdateFAR(
			ie.NewFARID(farIDDownlink),
			ie.NewApplyAction(ie.ApplyActionFORW),
			ie.NewUpdateForwardingParameters(
				ie.NewDestinationInterface(ie.InterfaceAccess),
				ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sw.PeerUplinkFTEID.TEID, sw.PeerUplinkFTEID.IPv4),
			),
		)
	} else {
		updateFAR = ie.NewUpdateFAR(ie.NewFARID(farIDDownlink), ie.NewApplyAction(ie.ApplyActionDROP))
	}
	params := message.SessionModificationRequestParams{
		CreateTrafficEndpoints: createTE,
		CreatePDRs:             []*ie.IE{ie.NewCreatePDR(pdrChildren...)},
		UpdateFARs:             []*ie.IE{updateFAR},
	}
	for _, b := range sw.RemoveDedicatedBearers {
		bp, bf, bq := bearerRemoval(b)
		params.RemovePDRs, params.RemoveFARs, params.RemoveQERs = append(params.RemovePDRs, bp...), append(params.RemoveFARs, bf...), append(params.RemoveQERs, bq...)
	}
	createdPDRs, err := p.client.ModifySessionFull(ctx, sw.SEID, params)
	if err != nil {
		return AccessLeg{}, fmt.Errorf("dataplane: PFCP Session Modification (access handover): %w", err)
	}
	var upfF ie.FTEIDValue
	if sw.TrafficEndpoint {
		upfF, err = findCreatedTrafficEndpointFTEID(createdPDRs, trafficEndpointFor(newID))
	} else {
		upfF, err = findCreatedPDRFTEID(createdPDRs, newID)
	}
	if err != nil {
		return AccessLeg{}, fmt.Errorf("dataplane: %w", err)
	}
	return AccessLeg{FTEID: FTEID{TEID: upfF.TEID, IPv4: upfF.IPv4}, UplinkPDRID: newID}, nil
}

// RemoveAccessLeg implements Provisioner.RemoveAccessLeg: Remove PDR for
// the old leg's uplink PDR. Its FAR/QER/URR are shared with the new leg
// and stay; the UPF keeps the removed PDR's unreported usage on the URR.
func (p *PFCPProvisioner) RemoveAccessLeg(ctx context.Context, seid uint64, uplinkPDRID uint16, trafficEndpoint bool) error {
	if uplinkPDRID == 0 {
		uplinkPDRID = pdrIDUplink
	}
	params := message.SessionModificationRequestParams{
		RemovePDRs: []*ie.IE{ie.NewRemovePDR(ie.NewPDRID(uplinkPDRID))},
	}
	if trafficEndpoint {
		// Audit C-4: removing the leg's Traffic Endpoint also removes the
		// PDRs on it (Table 7.5.4.1-1: "All the PDRs that refer to the
		// removed Traffic Endpoint shall be deleted") and frees its F-TEID.
		params = message.SessionModificationRequestParams{
			RemoveTrafficEndpoints: []*ie.IE{ie.NewRemoveTrafficEndpoint(ie.NewTrafficEndpointID(trafficEndpointFor(uplinkPDRID)))},
		}
	}
	_, err := p.client.ModifySessionFull(ctx, seid, params)
	if err != nil {
		return fmt.Errorf("dataplane: PFCP Session Modification (remove old access leg): %w", err)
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

// findCreatedTrafficEndpointFTEID returns the F-TEID the UPF allocated to
// Traffic Endpoint wantID (Table 7.5.3.5-1: "If the UP function allocates
// the F-TEID, this IE shall be present"). created may also hold other IE
// types, which are skipped.
func findCreatedTrafficEndpointFTEID(created []*ie.IE, wantID uint8) (ie.FTEIDValue, error) {
	for _, c := range created {
		if c.Type != ie.TypeCreatedTrafficEndpoint {
			continue
		}
		children, err := c.Children()
		if err != nil {
			continue
		}
		idIE := ie.Find(children, ie.TypeTrafficEndpointID)
		if idIE == nil {
			continue
		}
		if id, err := idIE.TrafficEndpointIDValue(); err != nil || id != wantID {
			continue
		}
		fteidIE := ie.Find(children, ie.TypeFTEID)
		if fteidIE == nil {
			return ie.FTEIDValue{}, fmt.Errorf("Created Traffic Endpoint %d missing F-TEID", wantID)
		}
		f, isChoose, err := fteidIE.FTEIDPFCPValue()
		if err != nil || isChoose {
			return ie.FTEIDValue{}, fmt.Errorf("Created Traffic Endpoint %d F-TEID unusable: %v", wantID, err)
		}
		return f, nil
	}
	return ie.FTEIDValue{}, fmt.Errorf("no Created Traffic Endpoint for Traffic Endpoint ID %d", wantID)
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
