// Package attach implements the access-neutral "resolve QoS + provision +
// charging" core shared by every GTPv2-C access front-end this SMF
// terminates — internal/smf/gtpc (every GTPv2-C access type),
// with N1/N2 (Stage G) expected to be a third caller eventually. This is
// exactly the extraction Phase 11's own compliance doc called for
// (docs/compliance/phase11-s2b-s6b.md's DEFERRED findings): "extracting
// the shared 'resolve QoS + provision + register session' core both
// handlers can call, rather than duplicating per-access-type logic
// indefinitely." See docs/compliance/phase11b-s2b-s6b-integration.md.
//
// What this package owns: local PCC QoS resolution (Stage B Phase 7),
// Gx CCR-I (Stage C Phase 9), Gy CCR-I (Stage C Phase 10b), and PFCP
// dataplane provisioning (internal/smf/dataplane), plus the CCR-T
// rollback if provisioning fails after Gx/Gy already succeeded — the
// exact sequence internal/smf/gtpc.handleCreateSession (via the merged Handler) established and
// docs/compliance/phase9-gx-diameter-client.md / phase10b's compliance
// docs already audited (TS 23.203 §7.2's IP-CAN session establishment
// call flow: request PCC rules and quota before committing bearer
// resources).
//
// What this package deliberately does NOT own, and why: session.Session
// construction and session.Manager.Put (each access front-end's Session
// struct carries access-specific fields — SGWControlFTEID's exact source
// IE differs between S5/S8-C's SGW and S2b's ePDG — so building the
// struct stays with the caller); RADIUS Accounting-Start (Stage C Phase
// 10c — best-effort, sent only *after* Put succeeds, so it stays a
// separate caller-invoked step, see SendRadiusStart); GTPv2-C wire
// parsing/marshaling (access-specific IE shapes: F-TEID Interface Types,
// message construction) and dedicated-bearer creation (Stage B Phase 8 —
// S2b does not support dedicated bearers yet, a separate DEFERRED item
// from this fix-up, see phase11b's compliance doc).
package attach

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/gy"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/radius"
)

// PeerQoS is the bearer QoS values a peer signaled in its own Bearer QoS
// IE (TS 29.274 Rel-15 §8.15) — access-agnostic: the IE has the same
// shape whether the peer is the SGW (S5/S8-C) or the ePDG (S2b).
type PeerQoS struct {
	PCI, PVI, PL, QCI          uint8
	MBRUL, MBRDL, GBRUL, GBRDL uint64
}

// Params is everything Establish needs. Fields with no equivalent on a
// given access front-end (e.g. S2b has no GxClient configured) should be
// left zero-valued — Establish treats a nil client exactly like "this
// integration is disabled", identical to how internal/smf/gtpc already
// behaves when Gx/Gy are unconfigured.
type Params struct {
	IMSI, APNName string
	// IPCANType is the Gx IP-CAN-Type for this session's access (audit
	// M-2: gx.IPCANType3GPPEPS for S5/S8, gx.IPCANTypeNon3GPPEPS for
	// S2a/S2b); zero sends 3GPP-EPS.
	IPCANType uint32
	// MSISDN (Stage F Phase 14) is this session's MSISDN, if the SGW/ePDG/
	// TWAN's Create Session Request carried one — the only source
	// attribute internal/smf/policy.HeaderEnrichmentRule currently
	// supports. Empty is valid (no MSISDN in the request, or this access
	// front-end doesn't carry one) — Establish silently skips header
	// enrichment in that case rather than sending an empty header value
	// (see Establish's own doc comment on this).
	MSISDN string
	UEIP   netip.Addr
	// UEIPv6 (Stage E Phase 13) is this session's allocated /64 prefix
	// address (netip.Prefix.Addr() — the all-zero-IID form; see
	// internal/pfcp/ie.NewUEIPAddressDestV6's doc comment for why only
	// the prefix part is ever meaningful for PDI matching), valid when
	// the PDN Type is IPv6 or IPv4v6.
	UEIPv6  netip.Addr
	EBI     uint8
	PeerQoS PeerQoS
	// SubscribedAPNAMBR is the Create Session Request's APN-AMBR (audit
	// M-3; TS 29.274 Table 7.2.1-1 "Aggregate Maximum Bit Rate
	// (APN-AMBR)"), nil if absent.
	SubscribedAPNAMBR *policy.AMBR

	// Policy is this APN's always-on local marking/enrichment config
	// (DSCP-by-QCI, header enrichment) — applied regardless of Gx status.
	Policy policy.Rule
	// FallbackPolicy is this APN's named local_policy entry, or nil if the
	// APN set no fallback_local_policy (config validation guarantees a
	// non-nil value here only ever comes from a real, existing
	// local_policy entry). Only consulted when GxClient is non-nil and its
	// CCR-I fails — see Establish's own doc comment and
	// policy.FallbackPolicy's doc comment for the full design.
	FallbackPolicy          *policy.FallbackPolicy
	NetworkInstance         string
	UplinkFTEID             dataplane.FTEID
	ChargingEnabled         bool
	InitialVolumeQuotaBytes uint64

	// GxClient nil means Gx is disabled for this access front-end or
	// deployment; when non-nil, a CCR-I failure rejects the Create Session
	// (Cause=System Failure) unless FallbackPolicy is set, in which case
	// Establish falls back to that named policy's AMBR/DedicatedBearer
	// instead (the user's explicit decision after further design
	// discussion: this deployment's PCRF is converged into its HSS, so a
	// Gx-unreachable condition means a much larger outage than this SMF
	// should silently degrade past by default — but an operator can still
	// opt a specific APN into a named local fallback, RFC 4006 §5.7's CCFH
	// concept in spirit, see policy.FallbackPolicy's doc comment).
	GxClient   *gx.Client
	GyClient   *gy.Client
	GyFallback string // "reject" or "static" — meaningless if GyClient is nil; Gy (OCS) is untouched, unrelated to the Gx/HSS-PCRF convergence reasoning above

	Provisioner dataplane.Provisioner
	Log         *slog.Logger
	// LogPrefix matches each access front-end's own existing log message
	// style ("S5/S8-C" or "S2b") so this shared package's log lines read
	// identically to the ones it replaces.
	LogPrefix string
}

// Result is what Establish produced, for the caller to fold into its own
// access-specific session.Session construction.
type Result struct {
	Provisioned dataplane.Provisioned
	SessQoS     dataplane.SessionQoS
	GxSessionID string
	GxRules     []policy.DynamicRule
	GySessionID string
	// GyFinalUnit/GyValidity (audit C-4) are the CCA-I's
	// Final-Unit-Indication (nil if none) and Validity-Time.
	// GyRestrictNow is set when the CCA-I granted nothing but asked for
	// REDIRECT or RESTRICT_ACCESS — RFC 4006 §8.34: "This indicates to the
	// Diameter credit-control client to execute the specified action
	// immediately". The session was provisioned with a zero quota and the
	// quota action, so the UPF already applies it; the caller installs the
	// allow-list.
	GyFinalUnit   *gy.FinalUnit
	GyValidity    time.Duration
	GyRestrictNow bool
	// FallbackDedicatedBearer is set only when Gx CCR-I failed and
	// Params.FallbackPolicy was configured with a DedicatedBearer — the
	// caller (internal/smf/gtpc.Handler) triggers dedicated-bearer creation
	// from this the same way it already does from a Gx-provided
	// DynamicRule, just from the opposite (Gx-failed) branch. nil in every
	// other case (Gx succeeded, Gx disabled, or no FallbackPolicy set).
	FallbackDedicatedBearer *policy.DedicatedBearerRule
	// APNAMBR is the APN-AMBR the session was provisioned with (nil:
	// none) and APNAMBRByPCRF whether the PCRF's CCA-I set it to a value
	// other than the subscribed one — TS 29.274 Table 7.2.2-1 then puts it
	// in the Create Session Response (audit M-3).
	APNAMBR       *policy.AMBR
	APNAMBRByPCRF bool
}

// Failure is Establish's error type — Cause is the exact GTPv2-C cause
// the caller should reject the Create Session Request with (rule C4/C5
// still apply: the caller builds the actual response, this package only
// decides which spec-defined cause fits).
type Failure struct {
	Cause uint8
	msg   string
}

func (f *Failure) Error() string { return f.msg }

func fail(cause uint8, msg string) *Failure { return &Failure{Cause: cause, msg: msg} }

// Establish resolves this session's QoS/PCC policy, performs Gx CCR-I and
// Gy CCR-I if configured (rolling either back via CCR-T if a later step
// in this same call fails), and provisions the PFCP dataplane. On success
// the caller still owns constructing and Put-ing its own session.Session
// and, only after Put succeeds, calling SendRadiusStart.
//
// Gx CCR-I failure: rejects (Cause=System Failure) unless
// Params.FallbackPolicy is set, in which case Establish applies that named
// policy's AMBR (as the session's MBR cap) and returns its
// DedicatedBearer via Result.FallbackDedicatedBearer for the caller to act
// on — see policy.FallbackPolicy's doc comment for the full design and its
// RFC 4006 §5.7 CCFH grounding.
func Establish(ctx context.Context, p Params) (*Result, error) {
	// Audit M-3: the session QER's MBR is the APN-AMBR (TS 29.244 Table
	// 7.5.2.5-1: "the APN-AMBR, for a QER that is referenced by all the
	// PDRs of the non-GBR bearers of a PDN connection") — TS 23.401
	// §4.7.3: "The subscribed APN-AMBR ... applies as APN-AMBR unless the
	// APN-AMBR is modified by ... the PDN GW, based on local policy ... or
	// PCRF interactions." Before audit M-3 it was the default bearer's
	// Bearer QoS MBR, a GBR-bearer field (normally 0), and the APN-AMBR IE
	// was ignored. Baseline: the subscribed value; Gx below may replace it.
	apnAMBR := p.SubscribedAPNAMBR
	var byPCRF bool
	sessQoS := dataplane.SessionQoS{}
	if dscp, ok := p.Policy.DSCPForQCI(p.PeerQoS.QCI); ok {
		sessQoS.HasDSCP, sessQoS.DSCP = true, dscp
	}

	// Stage F Phase 14: resolve this session's header-enrichment content,
	// if this APN has it configured. Silently skipped (Enabled stays
	// false) when the configured source attribute has no value for this
	// session (e.g. MSISDN wasn't in the Create Session Request) — sending
	// an empty header value would be worse than omitting the IE entirely,
	// and TS 29.244 places no requirement on this SMF to always enrich
	// every session on an enrichment-enabled APN.
	var sessHE dataplane.SessionHeaderEnrichment
	if p.Policy.HeaderEnrichment.Enabled {
		var value string
		switch p.Policy.HeaderEnrichment.SourceAttribute {
		case policy.SourceAttributeMSISDN:
			value = p.MSISDN
		}
		if value != "" {
			sessHE = dataplane.SessionHeaderEnrichment{Enabled: true, HeaderName: p.Policy.HeaderEnrichment.HeaderName, HeaderValue: value}
			p.Log.Info(p.LogPrefix+": header enrichment enabled for session", "imsi", p.IMSI, "apn", p.APNName, "header", p.Policy.HeaderEnrichment.HeaderName)
		} else {
			p.Log.Warn(p.LogPrefix+": header enrichment configured for APN but session has no value for the configured source attribute, skipping", "imsi", p.IMSI, "apn", p.APNName)
		}
	}

	// Stage C Phase 9: CCR-I before dataplane provisioning per TS 23.203
	// §7.2's IP-CAN session establishment call flow — see
	// docs/compliance/phase9-gx-diameter-client.md. gxSessionID/gxRules
	// stay zero-valued when Gx is disabled for this access front-end or
	// this deployment.
	var gxSessionID string
	var gxRules []policy.DynamicRule
	var fallbackDedicatedBearer *policy.DedicatedBearerRule
	if p.GxClient != nil {
		ccaRes, ccErr := p.GxClient.SendCCRI(ctx, gx.CCRIParams{IMSI: p.IMSI, APN: p.APNName, UEIP: netIP(p.UEIP), IPCANType: p.IPCANType, APNAMBR: p.SubscribedAPNAMBR})
		switch {
		case ccErr != nil, ccaRes != nil && ccaRes.ResultCode != 2001:
			if p.FallbackPolicy == nil {
				p.Log.Warn(p.LogPrefix+": Gx CCR-I failed, rejecting (no fallback_local_policy configured for this APN)", "imsi", p.IMSI, "apn", p.APNName, "error", ccErr)
				return nil, fail(ie.CauseSystemFailure, "gx CCR-I failed")
			}
			p.Log.Warn(p.LogPrefix+": Gx CCR-I failed, falling back to this APN's local_policy", "imsi", p.IMSI, "apn", p.APNName, "error", ccErr)
			// The local policy caps the subscribed APN-AMBR (EffectiveMBR:
			// the stricter of the two per direction).
			var sub policy.AMBR
			if p.SubscribedAPNAMBR != nil {
				sub = *p.SubscribedAPNAMBR
			}
			apnAMBR = nil
			if ul, dl, ok := p.FallbackPolicy.AMBR.EffectiveMBR(sub.UL, sub.DL); ok {
				apnAMBR = &policy.AMBR{UL: ul, DL: dl}
			}
			fallbackDedicatedBearer = p.FallbackPolicy.DedicatedBearer
		default:
			gxSessionID = ccaRes.GxSessionID
			gxRules = ccaRes.Rules
			if a := ccaRes.APNAMBR; a != nil {
				// TS 29.212 §5.3.39: "When provided in a CC-Answer, it
				// indicates the maximum bandwidth authorized by PCRF."
				byPCRF = p.SubscribedAPNAMBR == nil || *a != *p.SubscribedAPNAMBR
				apnAMBR = a
			}
		}
	}
	if apnAMBR != nil && (apnAMBR.UL != 0 || apnAMBR.DL != 0) {
		sessQoS.HasMBR, sessQoS.MBRUL, sessQoS.MBRDL = true, apnAMBR.UL, apnAMBR.DL
	}

	// Stage C Phase 10b: Gy CCR-I, same TS 23.203 §7.2 reasoning — the
	// PCEF requests its initial quota before committing bearer/URR
	// resources. quotaBytes starts as the local static fallback and is
	// overridden by the OCS's Granted-Service-Unit when Gy succeeds.
	var gySessionID string
	var gyFinal *gy.FinalUnit
	var gyValidity time.Duration
	var quotaAction *dataplane.QuotaAction
	var restrictNow bool
	quotaBytes := p.InitialVolumeQuotaBytes
	if p.ChargingEnabled && p.GyClient != nil {
		ccaRes, ccErr := p.GyClient.SendCCRI(ctx, gy.CCRIParams{
			IMSI: p.IMSI, APN: p.APNName, UEIP: netIP(p.UEIP), RequestedTotalOctets: p.InitialVolumeQuotaBytes,
		})
		switch {
		case ccErr != nil:
			p.Log.Warn(p.LogPrefix+": Gy CCR-I failed", "imsi", p.IMSI, "apn", p.APNName, "fallback", p.GyFallback, "error", ccErr)
			if p.GyFallback == "reject" {
				terminateGx(p.Log, p.GxClient, gxSessionID)
				return nil, fail(ie.CauseSystemFailure, "gy CCR-I failed and fallback=reject")
			}
			// fallback == "static": proceed on quotaBytes as already set above.
		case ccaRes.ResultCode != 2001:
			// Audit C-4: the OCS answered and denied the service (e.g.
			// 4012 DIAMETER_CREDIT_LIMIT_REACHED). gy.fallback covers an
			// unreachable OCS only; a denial is never overridden by a local
			// quota. TS 29.274 Table 8.4-1: "94 | Request rejected (reason
			// not specified)". No credit-control session was established,
			// so no CCR-T.
			p.Log.Warn(p.LogPrefix+": Gy CCR-I denied by the OCS, rejecting", "imsi", p.IMSI, "apn", p.APNName, "result_code", ccaRes.ResultCode)
			terminateGx(p.Log, p.GxClient, gxSessionID)
			return nil, fail(ie.CauseRequestRejected, "gy CCR-I denied")
		default:
			gySessionID = ccaRes.GySessionID
			gyFinal, gyValidity = ccaRes.FinalUnit, ccaRes.ValidityTime
			act := FinalAction(gyFinal, p.Provisioner)
			switch {
			case ccaRes.HasGrant && ccaRes.GrantedTotalOctets > 0:
				quotaBytes = ccaRes.GrantedTotalOctets
				if act != ActionTerminate {
					quotaAction = QuotaActionFor(gyFinal)
				}
			case gyFinal != nil && act != ActionTerminate:
				// RFC 4006 §8.34: no Granted-Service-Unit with REDIRECT or
				// RESTRICT_ACCESS — "execute the specified action
				// immediately". A zero quota makes the UPF apply the quota
				// action at once (TS 29.244 §5.2.2.3.1).
				quotaBytes, quotaAction, restrictNow = 0, QuotaActionFor(gyFinal), true
			default:
				// TS 32.299 §6.5.3: "When zero quota has been granted by
				// the OCS, the termination action shall be enforced at the
				// reception of the CCA message" — TERMINATE, or (TS 23.203
				// §6.1.8) this SMF's default termination action, which is
				// the same: no service.
				p.Log.Warn(p.LogPrefix+": Gy CCR-I granted no quota, rejecting (termination action)", "imsi", p.IMSI, "apn", p.APNName, "final_unit", gyFinal != nil)
				terminateGx(p.Log, p.GxClient, gxSessionID)
				terminateGy(p.Log, p.GyClient, gySessionID)
				return nil, fail(ie.CauseRequestRejected, "gy CCR-I granted no quota")
			}
		}
	}

	provisioned, err := p.Provisioner.Provision(ctx, dataplane.SessionRef{
		IMSI: p.IMSI, EBI: p.EBI, UEIP: p.UEIP, UEIPv6: p.UEIPv6, SGWUplinkFTEID: p.UplinkFTEID,
		NetworkInstance: p.NetworkInstance, QoS: sessQoS,
		Charging: dataplane.SessionCharging{
			Enabled: p.ChargingEnabled, InitialVolumeQuotaBytes: quotaBytes,
			Online: gySessionID != "", QuotaAction: quotaAction,
		},
		HeaderEnrichment: sessHE,
	})
	if err != nil {
		p.Log.Error(p.LogPrefix+": dataplane provisioning failed", "imsi", p.IMSI, "error", err)
		terminateGx(p.Log, p.GxClient, gxSessionID)
		terminateGy(p.Log, p.GyClient, gySessionID)
		return nil, fail(ie.CauseSystemFailure, "dataplane provisioning failed")
	}

	return &Result{Provisioned: provisioned, SessQoS: sessQoS, GxSessionID: gxSessionID, GxRules: gxRules, GySessionID: gySessionID,
		GyFinalUnit: gyFinal, GyValidity: gyValidity, GyRestrictNow: restrictNow,
		FallbackDedicatedBearer: fallbackDedicatedBearer, APNAMBR: apnAMBR, APNAMBRByPCRF: byPCRF}, nil
}

// TerminateOnPutFailure rolls back a successful Establish (Gx/Gy CCR-T,
// dataplane Release) for the rare case where the caller's own
// session.Manager.Put fails after Establish already succeeded — mirrors
// internal/smf/gtpc.handleCreateSession (via the merged Handler)'s original inline rollback on this
// same "should be unreachable, C8 already evicted any collision" path.
func TerminateOnPutFailure(ctx context.Context, p Params, r *Result) {
	// Audit M-4: in the background; the reject does not wait for it.
	panicguard.Go(p.Log, "attach roll-back", func() {
		p.Provisioner.Release(context.Background(), dataplane.SessionRef{IMSI: p.IMSI, EBI: p.EBI}, r.Provisioned)
	})
	terminateGx(p.Log, p.GxClient, r.GxSessionID)
	terminateGy(p.Log, p.GyClient, r.GySessionID)
}

// terminateGx/terminateGy roll back a credit-control or IP-CAN session
// opened by a failed attach. Audit M-4: they run in the background — the
// Create Session reject does not depend on their answers, and a slow PCRF
// or OCS must not hold it up (TS 23.401 §5.3.8.2.1 likewise has the PDN GW
// answer before the PCRF termination).
func terminateGx(log *slog.Logger, c *gx.Client, sessionID string) {
	if sessionID != "" && c != nil {
		panicguard.Go(log, "Gx CCR-T roll-back", func() { c.SendCCRT(context.Background(), sessionID) })
	}
}

func terminateGy(log *slog.Logger, c *gy.Client, sessionID string) {
	if sessionID != "" && c != nil {
		// ccRequestNumber=1, usedTotalOctets=0: this rollback path fires
		// when a Gy session was just established (CCR-I succeeded) but a
		// later step in this same Establish call failed before any real
		// usage occurred — unchanged from internal/smf/gtpc's original
		// inline call site's literal argument values.
		panicguard.Go(log, "Gy CCR-T roll-back", func() { c.SendCCRT(context.Background(), sessionID, 1, 0) })
	}
}

// SendRadiusStart sends RADIUS Accounting-Start (Stage C Phase 10c),
// best-effort — the caller must only call this after its own
// session.Manager.Put has already succeeded (see this package's doc
// comment: RADIUS accounting is not part of Establish's atomic
// resolve+provision+charging contract, matching
// internal/smf/gtpc.handleCreateSession (via the merged Handler)'s original ordering, where a
// RADIUS failure never rejects or rolls back an otherwise-accepted
// Create Session). c may be nil (RADIUS disabled) — a no-op then.
func SendRadiusStart(ctx context.Context, c *radius.Client, log *slog.Logger, logPrefix string, chargingID uint32, imsi, apn string, ueIP netip.Addr) {
	if c == nil {
		return
	}
	if err := c.SendStart(ctx, radius.AccountingParams{ChargingID: chargingID, IMSI: imsi, APN: apn, UEIP: ueIP}); err != nil {
		log.Warn(logPrefix+": RADIUS Accounting-Start failed", "imsi", imsi, "error", err)
	}
}

func netIP(a netip.Addr) net.IP {
	if !a.IsValid() {
		return nil
	}
	return a.AsSlice()
}
