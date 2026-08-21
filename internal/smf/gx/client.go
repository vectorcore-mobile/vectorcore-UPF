package gx

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"vectorcore-upf/internal/diameter/peer"
	"vectorcore-upf/internal/smf/policy"
)

// gxApplicationID and gxCCCommandCode/gxRACommandCode are TS 29.212
// Rel-15 §5.1/§5.6.2-§5.6.5's spec-defined constants — see dict.go's doc
// comment and docs/compliance/phase9-gx-diameter-client.md for the quoted
// extracts.
const (
	gxApplicationID = 16777238
	gxCCCommandCode = 272
	gxRACommandCode = 258
	// diameterSuccess is RFC 6733 §7.1.2's DIAMETER_SUCCESS Result-Code —
	// a base-protocol constant, not Gx-specific, so it is not part of
	// dict.go's Gx dictionary or this phase's TS 29.212 constant
	// inventory.
	diameterSuccess = 2001
	// ccRequestTypeInitial/Update/Terminate are RFC 4006 §8.7's
	// CC-Request-Type values (base Credit-Control-Application, reused by
	// Gx per TS 29.212 §5.6.2 without redefinition — see the compliance
	// doc).
	ccRequestTypeInitial   = 1
	ccRequestTypeUpdate    = 2
	ccRequestTypeTerminate = 3
)

// Config is this client's Gx-application identity/timing configuration — a
// same-shaped copy of internal/config/smf.GxConfig (plus the OriginHost/
// OriginRealm shared identity from internal/config/smf.DiameterConfig)
// kept independent so this package has no import-time dependency on the
// config package (mirrors internal/smf/dataplane's own FTEID/
// DedicatedBearerQoS structs being local copies rather than config-package
// types). Peer connectivity (addresses, transport, retry, QoS) is no
// longer part of this struct as of Stage C Phase 9c — see peer.Config,
// passed separately to New.
type Config struct {
	OriginHost, OriginRealm string
	DestinationRealm        string
	RequestTimeoutSeconds   int
}

// RARHandler is the seam a Gx client's caller (internal/smf/gtpc.Handler)
// implements to apply a PCRF-pushed rule change (TS 29.212 §5.6.4's RAR)
// to this project's session/QER model. Returning a non-2001 Result-Code
// causes the Client to answer RAA with that code instead.
type RARHandler interface {
	HandleReAuth(gxSessionID string, install []policy.DynamicRule, removeNames []string) (resultCode uint32)
}

// Client is this SMF's Gx Diameter client (TS 29.212 §5.1: "The PCEF acts
// as the Diameter client"). See doc.go for the hard PCEF-only scope
// boundary — this type never accepts an inbound Diameter connection and
// never originates RAR.
//
// As of Stage C Phase 9c, connection management (dial, reconnect, peer
// selection, watchdog) is delegated entirely to internal/diameter/peer. As
// of the Stage C fix-up documented in
// docs/compliance/phase10d-unified-diameter-manager.md, this Client no
// longer owns its *peer.Manager — New takes an existing one (constructed
// once in cmd/vectorcore-smf/main.go and shared with internal/smf/gy) and
// registers Gx's own command handlers on it via Handle, so Gx and Gy share
// one Diameter connection, one CER/CEA handshake, and one reconnect loop
// per configured peer instead of each running an independent stack. See
// internal/diameter/peer's package doc comment for why this is a
// registration model rather than an ownership hierarchy like
// vectorcore-mme's s6a.Handlers-owns-S13/SGd/SLg.
type Client struct {
	cfg   Config
	log   *slog.Logger
	dp    *dict.Parser
	peers *peer.Manager
	rar   RARHandler

	mu      sync.Mutex
	pending map[uint32]chan *diam.Message // keyed by HopByHopID
}

// New loads this package's Gx dictionary and constructs a Client
// registered on peers (an existing, already-constructed
// internal/diameter/peer.Manager — shared with internal/smf/gy if Gy is
// also enabled; see that package's Config doc comment). New does not
// start peers' connect loop — the caller starts/closes the shared Manager
// itself (once, regardless of how many applications registered on it),
// not this Client. rar handles PCRF-initiated RAR; may be nil if the
// caller does not need dynamic rule pushes (CCR-I/CCA-I still work).
func New(peers *peer.Manager, cfg Config, rar RARHandler, log *slog.Logger) (*Client, error) {
	if err := loadDictionary(); err != nil {
		return nil, fmt.Errorf("gx: load dictionary: %w", err)
	}
	c := &Client{cfg: cfg, log: log, dp: dict.Default, peers: peers, rar: rar, pending: make(map[uint32]chan *diam.Message)}
	c.peers.EnableApplication(vendor3GPP, gxApplicationID)
	c.peers.Handle(diam.CommandIndex{AppID: gxApplicationID, Code: gxCCCommandCode, Request: false}, diam.HandlerFunc(c.handleCCA))
	c.peers.Handle(diam.CommandIndex{AppID: gxApplicationID, Code: gxRACommandCode, Request: true}, diam.HandlerFunc(c.handleRAR))
	return c, nil
}

// Peers exposes the shared Manager for OAM reporting (peer state
// snapshots) without giving callers a way to bypass SelectPeer/
// ReportTransactionFailure's bookkeeping.
func (c *Client) Peers() []peer.PeerStatus { return c.peers.Snapshot() }

// CCRIParams is what SendCCRI needs to build a CCR-I per TS 29.212
// §5.6.2's Message Format (docs/compliance/phase9-gx-diameter-client.md
// quotes the full ABNF).
type CCRIParams struct {
	IMSI string
	APN  string
	UEIP net.IP
}

// CCAResult is a CCA-I's decoded content this package's caller needs.
type CCAResult struct {
	// GxSessionID is the Diameter Session-Id this Gx session was
	// established under — pass to SendCCRT to terminate it later. Empty
	// if ResultCode != 2001 (no session was actually established).
	GxSessionID string
	ResultCode  uint32
	Rules       []policy.DynamicRule
}

// SendCCRI sends a CCR-I (TS 29.212 §5.6.2, CC-Request-Type=
// INITIAL_REQUEST) and waits for the matching CCA (§5.6.3) or ctx/
// timeout. Per TS 23.203 §7.2's IP-CAN session establishment call flow,
// this is sent by the PCEF before local dataplane resources are
// committed, so the returned rules can shape what gets provisioned — see
// internal/smf/gtpc.Handler's Create Session ordering.
func (c *Client) SendCCRI(ctx context.Context, p CCRIParams) (*CCAResult, error) {
	sessionID := newSessionID(c.cfg.OriginHost)
	m := diam.NewRequest(gxCCCommandCode, gxApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(gxApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(ccRequestTypeInitial))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			// RFC 4006 §8.47's SubscriptionIdType — END_USER_IMSI (1) is
			// the base-protocol enum this project relies on (not
			// TS 29.212-specific; no local quoted extract needed under
			// this phase's own scope, see the compliance doc).
			diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(1)),
			diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String(p.IMSI)),
		},
	})
	// TS 29.212 §5.3.27: "3GPP-EPS (5)" — this project's only access
	// type.
	m.NewAVP(1027, avp.Mbit, vendor3GPP, datatype.Enumerated(5))
	m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String(p.APN))
	if p.UEIP != nil {
		m.NewAVP(avp.FramedIPAddress, avp.Mbit, 0, datatype.Address(p.UEIP))
	}

	resp, err := c.roundTrip(ctx, m)
	if err != nil {
		return nil, err
	}
	return c.decodeCCA(resp, sessionID)
}

// SendCCRT sends a CCR-T (TS 29.212 §5.6.2, CC-Request-Type=
// TERMINATION_REQUEST) for gxSessionID, best-effort — matching
// internal/smf/dataplane.Provisioner.Release's fire-and-forget-after-the-
// fact philosophy: a session being deleted locally must not be blocked or
// rolled back by a slow/unreachable PCRF.
func (c *Client) SendCCRT(ctx context.Context, gxSessionID string) {
	m := diam.NewRequest(gxCCCommandCode, gxApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(gxSessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(gxApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(ccRequestTypeTerminate))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(1))

	if _, err := c.roundTrip(ctx, m); err != nil {
		c.log.Warn("gx: CCR-T failed (best-effort, session already torn down locally)", "gx_session_id", gxSessionID, "error", err)
	}
}

// roundTrip selects a Ready Gx-application peer via internal/diameter/peer
// (Stage C Phase 9c — was a single stored connection before this phase),
// reporting the selected peer as failed (internal/diameter/peer.Manager.
// ReportTransactionFailure) on a write error so Manager can fail over to
// another configured peer immediately rather than waiting on a watchdog
// timeout, matching vectorcore-mme's own s6a.SendAIR pattern.
func (c *Client) roundTrip(ctx context.Context, m *diam.Message) (*diam.Message, error) {
	selected, err := c.peers.SelectPeer(gxApplicationID, c.cfg.DestinationRealm)
	if err != nil {
		return nil, fmt.Errorf("gx: %w", err)
	}

	ch := make(chan *diam.Message, 1)
	hbh := m.Header.HopByHopID
	c.mu.Lock()
	c.pending[hbh] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, hbh)
		c.mu.Unlock()
	}()

	if _, err := m.WriteTo(selected.Connection); err != nil {
		c.peers.ReportTransactionFailure(selected.Name)
		return nil, fmt.Errorf("gx: write request to peer %s: %w", selected.Name, err)
	}
	timeout := time.Duration(c.cfg.RequestTimeoutSeconds) * time.Second
	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("gx: request to peer %s timed out after %s", selected.Name, timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) handleCCA(_ diam.Conn, m *diam.Message) {
	c.mu.Lock()
	ch, ok := c.pending[m.Header.HopByHopID]
	c.mu.Unlock()
	if !ok {
		c.log.Warn("gx: received CCA with no matching pending request", "hop_by_hop_id", m.Header.HopByHopID)
		return
	}
	ch <- m
}

func (c *Client) decodeCCA(m *diam.Message, sessionID string) (*CCAResult, error) {
	res := &CCAResult{}
	rcAVP, err := m.FindAVP(avp.ResultCode, 0)
	if err != nil {
		return nil, fmt.Errorf("gx: CCA missing mandatory Result-Code: %w", err)
	}
	rc, ok := rcAVP.Data.(datatype.Unsigned32)
	if !ok {
		return nil, fmt.Errorf("gx: Result-Code has unexpected AVP data type %T", rcAVP.Data)
	}
	res.ResultCode = uint32(rc)
	if res.ResultCode != diameterSuccess {
		return res, nil
	}
	res.GxSessionID = sessionID

	installs, _ := m.FindAVPs(avpChargingRuleInstallCode(), vendor3GPP)
	for _, inst := range installs {
		grp, ok := inst.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		defs, _ := findAllChildren(grp, avpChargingRuleDefinitionCode(), vendor3GPP)
		for _, d := range defs {
			dg, ok := d.Data.(*diam.GroupedAVP)
			if !ok {
				continue
			}
			rule, err := chargingRuleFromDefinition(dg)
			if err != nil {
				c.log.Warn("gx: skipping malformed Charging-Rule-Definition in CCA", "gx_session_id", sessionID, "error", err)
				continue
			}
			res.Rules = append(res.Rules, rule)
		}
	}
	return res, nil
}

// handleRAR answers TS 29.212 §5.6.4's Re-Auth-Request. Per this
// package's hard scope boundary (doc.go), this is the SMF reacting to its
// own configured PCRF peer, never deciding policy itself: install/remove
// AVPs are parsed and handed to c.rar verbatim.
//
// DEFERRED (see docs/compliance/phase9-gx-diameter-client.md): applying
// an RAR-installed rule that requires a *new* dedicated bearer, or
// removing one an RAR-removed rule previously created, needs the
// session's SGW S5/S8-C UDP address and the live transport.Conn stored
// for later async use — RAR arrives with no inbound GTPv2-C request to
// piggyback conn/addr from, unlike Stage B Phase 8's synchronous
// createDedicatedBearer call at session-establishment time. c.rar's
// HandleReAuth still updates the session's QER/rule state for the
// existing default bearer; only the *new-dedicated-bearer-via-RAR* path
// is deferred.
func (c *Client) handleRAR(conn diam.Conn, m *diam.Message) {
	sidAVP, err := m.FindAVP(avp.SessionID, 0)
	if err != nil {
		return
	}
	sid, _ := sidAVP.Data.(datatype.UTF8String)

	var install []policy.DynamicRule
	var removeNames []string
	installs, _ := m.FindAVPs(avpChargingRuleInstallCode(), vendor3GPP)
	for _, inst := range installs {
		grp, ok := inst.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		defs, _ := findAllChildren(grp, avpChargingRuleDefinitionCode(), vendor3GPP)
		for _, d := range defs {
			dg, ok := d.Data.(*diam.GroupedAVP)
			if !ok {
				continue
			}
			if rule, err := chargingRuleFromDefinition(dg); err == nil {
				install = append(install, rule)
			}
		}
	}
	removes, _ := m.FindAVPs(avpChargingRuleRemoveCode(), vendor3GPP)
	for _, rem := range removes {
		grp, ok := rem.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		names, _ := findAllChildren(grp, avpChargingRuleName, vendor3GPP)
		for _, n := range names {
			if s, ok := n.Data.(datatype.OctetString); ok {
				removeNames = append(removeNames, string(s))
			}
		}
	}

	resultCode := uint32(diameterSuccess)
	if c.rar != nil {
		resultCode = c.rar.HandleReAuth(string(sid), install, removeNames)
	}

	a := m.Answer(resultCode)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	if _, err := a.WriteTo(conn); err != nil {
		c.log.Warn("gx: failed to send RAA", "gx_session_id", string(sid), "error", err)
	}
}

// avpChargingRuleInstallCode/avpChargingRuleDefinitionCode/
// avpChargingRuleRemoveCode exist only so client.go doesn't hardcode the
// same literal codes mapping.go already names — see mapping.go's const
// block for the cited spec sources.
func avpChargingRuleInstallCode() uint32    { return 1001 }
func avpChargingRuleDefinitionCode() uint32 { return 1003 }
func avpChargingRuleRemoveCode() uint32     { return 1002 }

// findAllChildren returns every AVP in g matching code/vendorID.
func findAllChildren(g *diam.GroupedAVP, code uint32, vendorID uint32) ([]*diam.AVP, error) {
	var out []*diam.AVP
	for _, a := range g.AVP {
		if a.Code == code && a.VendorID == vendorID {
			out = append(out, a)
		}
	}
	return out, nil
}

var sessionIDCounter uint32

// newSessionID builds a Diameter Session-Id per RFC 6733 §8.8:
// "<DiameterIdentity>;<high 32 bits>;<low 32 bits>[;<optional value>]" —
// base-protocol format, not Gx-specific, so not part of this phase's TS
// 29.212 constant inventory. High/low are a Unix-time high word plus a
// process-local monotonic counter mixed with a few random bits, which is
// sufficient to be unique per (OriginHost, process) pair without needing
// persistent state across restarts.
func newSessionID(originHost string) string {
	var randBuf [4]byte
	_, _ = rand.Read(randBuf[:])
	low := atomic.AddUint32(&sessionIDCounter, 1)<<8 | uint32(randBuf[0])
	return fmt.Sprintf("%s;%d;%d", originHost, uint32(time.Now().Unix()), low)
}
