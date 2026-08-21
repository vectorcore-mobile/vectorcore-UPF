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

	"vectorcore-upf/internal/gtpv2/ie"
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
	UEIP          netip.Addr
	EBI           uint8
	PeerQoS       PeerQoS

	Policy                  policy.Rule
	NetworkInstance         string
	UplinkFTEID             dataplane.FTEID
	ChargingEnabled         bool
	InitialVolumeQuotaBytes uint64

	GxClient   *gx.Client
	GxFallback string // "reject" or "static" — meaningless if GxClient is nil
	GyClient   *gy.Client
	GyFallback string // "reject" or "static" — meaningless if GyClient is nil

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
func Establish(ctx context.Context, p Params) (*Result, error) {
	sessQoS := dataplane.SessionQoS{}
	if mbrUL, mbrDL, ok := p.Policy.EffectiveMBR(p.PeerQoS.MBRUL, p.PeerQoS.MBRDL); ok {
		sessQoS.HasMBR, sessQoS.MBRUL, sessQoS.MBRDL = true, mbrUL, mbrDL
	}
	if dscp, ok := p.Policy.DSCPForQCI(p.PeerQoS.QCI); ok {
		sessQoS.HasDSCP, sessQoS.DSCP = true, dscp
	}

	// Stage C Phase 9: CCR-I before dataplane provisioning per TS 23.203
	// §7.2's IP-CAN session establishment call flow — see
	// docs/compliance/phase9-gx-diameter-client.md. gxSessionID/gxRules
	// stay zero-valued when Gx is disabled for this access front-end or
	// this deployment.
	var gxSessionID string
	var gxRules []policy.DynamicRule
	if p.GxClient != nil {
		ccaRes, ccErr := p.GxClient.SendCCRI(ctx, gx.CCRIParams{IMSI: p.IMSI, APN: p.APNName, UEIP: netIP(p.UEIP)})
		switch {
		case ccErr != nil, ccaRes != nil && ccaRes.ResultCode != 2001:
			p.Log.Warn(p.LogPrefix+": Gx CCR-I failed", "imsi", p.IMSI, "apn", p.APNName, "fallback", p.GxFallback, "error", ccErr)
			if p.GxFallback == "reject" {
				return nil, fail(ie.CauseSystemFailure, "gx CCR-I failed and fallback=reject")
			}
			// fallback == "static": proceed on the locally-resolved sessQoS above.
		default:
			gxSessionID = ccaRes.GxSessionID
			gxRules = ccaRes.Rules
		}
	}

	// Stage C Phase 10b: Gy CCR-I, same TS 23.203 §7.2 reasoning — the
	// PCEF requests its initial quota before committing bearer/URR
	// resources. quotaBytes starts as the local static fallback and is
	// overridden by the OCS's Granted-Service-Unit when Gy succeeds.
	var gySessionID string
	quotaBytes := p.InitialVolumeQuotaBytes
	if p.ChargingEnabled && p.GyClient != nil {
		ccaRes, ccErr := p.GyClient.SendCCRI(ctx, gy.CCRIParams{
			IMSI: p.IMSI, APN: p.APNName, UEIP: netIP(p.UEIP), RequestedTotalOctets: p.InitialVolumeQuotaBytes,
		})
		switch {
		case ccErr != nil, ccaRes != nil && ccaRes.ResultCode != 2001:
			p.Log.Warn(p.LogPrefix+": Gy CCR-I failed", "imsi", p.IMSI, "apn", p.APNName, "fallback", p.GyFallback, "error", ccErr)
			if p.GyFallback == "reject" {
				terminateGx(ctx, p.GxClient, gxSessionID)
				return nil, fail(ie.CauseSystemFailure, "gy CCR-I failed and fallback=reject")
			}
			// fallback == "static": proceed on quotaBytes as already set above.
		default:
			gySessionID = ccaRes.GySessionID
			if ccaRes.HasGrant {
				quotaBytes = ccaRes.GrantedTotalOctets
			}
		}
	}

	provisioned, err := p.Provisioner.Provision(ctx, dataplane.SessionRef{
		IMSI: p.IMSI, EBI: p.EBI, UEIP: p.UEIP, SGWUplinkFTEID: p.UplinkFTEID,
		NetworkInstance: p.NetworkInstance, QoS: sessQoS,
		Charging: dataplane.SessionCharging{Enabled: p.ChargingEnabled, InitialVolumeQuotaBytes: quotaBytes},
	})
	if err != nil {
		p.Log.Error(p.LogPrefix+": dataplane provisioning failed", "imsi", p.IMSI, "error", err)
		terminateGx(ctx, p.GxClient, gxSessionID)
		terminateGy(ctx, p.GyClient, gySessionID)
		return nil, fail(ie.CauseSystemFailure, "dataplane provisioning failed")
	}

	return &Result{Provisioned: provisioned, SessQoS: sessQoS, GxSessionID: gxSessionID, GxRules: gxRules, GySessionID: gySessionID}, nil
}

// TerminateOnPutFailure rolls back a successful Establish (Gx/Gy CCR-T,
// dataplane Release) for the rare case where the caller's own
// session.Manager.Put fails after Establish already succeeded — mirrors
// internal/smf/gtpc.handleCreateSession (via the merged Handler)'s original inline rollback on this
// same "should be unreachable, C8 already evicted any collision" path.
func TerminateOnPutFailure(ctx context.Context, p Params, r *Result) {
	p.Provisioner.Release(ctx, dataplane.SessionRef{IMSI: p.IMSI, EBI: p.EBI}, r.Provisioned)
	terminateGx(ctx, p.GxClient, r.GxSessionID)
	terminateGy(ctx, p.GyClient, r.GySessionID)
}

func terminateGx(ctx context.Context, c *gx.Client, sessionID string) {
	if sessionID != "" && c != nil {
		c.SendCCRT(ctx, sessionID)
	}
}

func terminateGy(ctx context.Context, c *gy.Client, sessionID string) {
	if sessionID != "" && c != nil {
		// ccRequestNumber=1, usedTotalOctets=0: this rollback path fires
		// when a Gy session was just established (CCR-I succeeded) but a
		// later step in this same Establish call failed before any real
		// usage occurred — unchanged from internal/smf/gtpc's original
		// inline call site's literal argument values.
		c.SendCCRT(ctx, sessionID, 1, 0)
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
