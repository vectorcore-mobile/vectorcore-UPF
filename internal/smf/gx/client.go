package gx

import (
	"context"
	"crypto/rand"
	"errors"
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

// AVP codes and values for reporting an access change (audit M-2), each
// quoted from docs/specs/29212-f90.doc (Table 5.3.1 rows and §5.3.x value
// lists) or docs/specs/29273-f40.docx — see
// docs/compliance/m2-access-handover.md's constant inventory.
const (
	avpEventTrigger = 1006 // §5.3.7: "Event-Trigger AVP (AVP code 1006) is of type Enumerated"
	avpIPCANType    = 1027 // §5.3.27: "IP-CAN-Type AVP (AVP code 1027) is of type Enumerated"
	avpRATType      = 1032 // §5.3.31: "RAT-Type AVP (AVP code 1032) is of type Enumerated"
	avpANGWAddress  = 1050 // Table 5.3.1: "AN-GW-Address | 1050 | 5.3.49 | Address"
	avpANTrusted    = 1503 // TS 29.273 §5.2.3.9: "AN-Trusted AVP (AVP Code 1503) is of type Enumerated"

	// Event-Trigger values, §5.3.7.
	eventTriggerRATChange       = 2  // "RAT_CHANGE (2)"
	eventTriggerIPCANChange     = 7  // "IP-CAN_CHANGE (7)"
	eventTriggerNoEventTriggers = 14 // "NO_EVENT_TRIGGERS (14)"
)

// IP-CAN-Type values, TS 29.212 §5.3.27: "3GPP-EPS (5)" and
// "Non-3GPP-EPS (6)".
const (
	IPCANType3GPPEPS    uint32 = 5
	IPCANTypeNon3GPPEPS uint32 = 6
)

// AN-Trusted values, TS 29.273 §5.2.3.9: "TRUSTED (0)", "UNTRUSTED (1)".
const (
	ANTrusted   uint32 = 0
	ANUntrusted uint32 = 1
)

// RATTypeFromGTP maps a GTPv2-C RAT Type (TS 29.274 Table 8.17-1) to the
// Gx RAT-Type AVP value (TS 29.212 §5.3.31) per TS 29.212 Annex C Table
// C-1 ("RAT-Type specified for GTPv2" → "PCC related RAT-Type"): 1 UTRAN →
// 1000, 2 GERAN → 1001, 3 WLAN → 0, 4 GAN → 1002, 6 EUTRAN → 1004, 7
// Virtual → 1, 8 EUTRAN-NB-IoT → 1005. Other values have no Table C-1 row.
func RATTypeFromGTP(gtp uint8) (uint32, bool) {
	switch gtp {
	case 1:
		return 1000, true
	case 2:
		return 1001, true
	case 3:
		return 0, true
	case 4:
		return 1002, true
	case 6:
		return 1004, true
	case 7:
		return 1, true
	case 8:
		return 1005, true
	}
	return 0, false
}

// ErrAccessChangeNotArmed is SendCCRUAccessChange's result when the PCRF
// has armed neither RAT_CHANGE nor IP-CAN_CHANGE for the session: both
// require provisioning (§5.3.7 NOTE 2 lists the exceptions; these are not
// among them), so no CCR-U is sent.
var ErrAccessChangeNotArmed = errors.New("gx: PCRF has not armed RAT_CHANGE or IP-CAN_CHANGE")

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
	HandleReAuth(gxSessionID string, r ReAuth) (resultCode uint32)
}

// ReAuth is one RAR's policy content (TS 29.212 §5.6.4).
type ReAuth struct {
	Install     []policy.DynamicRule
	RemoveNames []string
	// APNAMBR is the authorized APN-AMBR from the RAR's command-level
	// QoS-Information (§4.5.5.7), nil if the RAR carries none (audit M-3).
	APNAMBR *policy.AMBR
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

	mu       sync.Mutex
	pending  map[uint32]chan *diam.Message // keyed by HopByHopID
	sessions map[string]*sessionState      // keyed by Gx Session-Id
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
	c := &Client{cfg: cfg, log: log, dp: dict.Default, peers: peers, rar: rar, pending: make(map[uint32]chan *diam.Message), sessions: make(map[string]*sessionState)}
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
	// IPCANType is the session's IP-CAN-Type (IPCANType3GPPEPS or
	// IPCANTypeNon3GPPEPS); zero sends 3GPP-EPS, as before audit M-2.
	// §5.3.27: "The IP-CAN-Type AVP shall always be present during the
	// IP-CAN session establishment."
	IPCANType uint32
	// APNAMBR is the subscribed APN-AMBR (the Create Session Request's,
	// audit M-3), nil if not available. §4.5.1: "The PCEF shall also
	// include the APN-AMBR if available using the APN-Aggregate-Max-
	// Bitrate-DL/UL AVPs".
	APNAMBR *policy.AMBR
}

// AccessChangeParams is SendCCRUAccessChange's input: the session's new
// access after a handover (audit M-2).
type AccessChangeParams struct {
	GxSessionID string
	IPCANType   uint32
	// HasRATType/RATType: the new Gx RAT-Type (see RATTypeFromGTP).
	HasRATType bool
	RATType    uint32
	// ANGWAddress is the new access gateway's control-plane address (SGW
	// or ePDG/TWAN) — §5.3.49 "the control plane IPv4 and/or IPv6 (if
	// available) address(es) of the access node gateway (SGW for 3GPP and
	// AGW/ePDG for non-3GPP accesses)".
	ANGWAddress net.IP
	// HasANTrusted/ANTrusted: AN-Trusted for a non-3GPP access.
	HasANTrusted bool
	ANTrusted    uint32
}

// sessionState is what this Client tracks per Gx session: the next
// CC-Request-Number (RFC 4006 §8.2: "starts from zero and is incremented
// by one for each subsequent request") and the Event-Triggers the PCRF has
// armed (§4.5.3 / §5.3.7: provided in CCA or RAR, a new list replacing
// the old, NO_EVENT_TRIGGERS clearing it, absence leaving it unchanged).
type sessionState struct {
	nextRequestNumber uint32
	triggers          map[uint32]bool
}

// CCAResult is a CCA-I's decoded content this package's caller needs.
type CCAResult struct {
	// GxSessionID is the Diameter Session-Id this Gx session was
	// established under — pass to SendCCRT to terminate it later. Empty
	// if ResultCode != 2001 (no session was actually established).
	GxSessionID string
	ResultCode  uint32
	Rules       []policy.DynamicRule
	// RemoveNames are Charging-Rule-Remove rule names (a CCA-U may carry
	// them, TS 29.212 §5.6.3).
	RemoveNames []string
	// APNAMBR is the authorized APN-AMBR (command-level QoS-Information,
	// §4.5.5.7), nil if the CCA carries none (audit M-3).
	APNAMBR *policy.AMBR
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
	// TS 29.212 §5.3.27: "3GPP-EPS (5)" for S5/S8, "Non-3GPP-EPS (6)" for
	// S2a/S2b (audit M-2: every session used to be reported as 3GPP-EPS).
	ipCanType := p.IPCANType
	if ipCanType == 0 {
		ipCanType = IPCANType3GPPEPS
	}
	m.NewAVP(avpIPCANType, avp.Mbit, vendor3GPP, datatype.Enumerated(ipCanType))
	m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String(p.APN))
	if p.UEIP != nil {
		m.NewAVP(avp.FramedIPAddress, avp.Mbit, 0, datatype.Address(p.UEIP))
	}
	if a := p.APNAMBR; a != nil {
		// §5.3.16 QoS-Information carrying only the APN-AMBR AVPs (§5.3.39/
		// §5.3.40: in a CC-Request, "the subscribed maximum bitrate").
		var q []*diam.AVP
		if a.UL != 0 {
			// Table 5.3.1: V set, M not set.
			q = append(q, diam.NewAVP(avpAPNAggregateMaxBitrateUL, avp.Vbit, vendor3GPP, datatype.Unsigned32(kbpsToBps(a.UL))))
		}
		if a.DL != 0 {
			q = append(q, diam.NewAVP(avpAPNAggregateMaxBitrateDL, avp.Vbit, vendor3GPP, datatype.Unsigned32(kbpsToBps(a.DL))))
		}
		if len(q) > 0 {
			m.NewAVP(avpQoSInformation, avp.Mbit|avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: q})
		}
	}

	resp, err := c.roundTrip(ctx, m)
	if err != nil {
		return nil, err
	}
	res, err := c.decodeCCA(resp, sessionID)
	if err == nil && res.ResultCode == diameterSuccess {
		c.mu.Lock()
		st := &sessionState{nextRequestNumber: 1, triggers: map[uint32]bool{}}
		applyEventTriggers(st, resp)
		c.sessions[sessionID] = st
		c.mu.Unlock()
	}
	return res, err
}

// SendCCRUAccessChange reports an access change of the IP-CAN session (a
// handover between 3GPP and non-3GPP access, audit M-2; TS 23.402
// §8.2.1.1 step 8 / §8.2.3 step 6A, PCEF-initiated IP-CAN Session
// Modification) with a CCR-U (CC-Request-Type UPDATE_REQUEST, RFC 4006
// §8.3), and returns the CCA. Only the armed triggers are reported:
//   - RAT_CHANGE: "The new RAT type shall be provided in the RAT-Type AVP
//     and AN-Trusted AVP if applicable."
//   - IP-CAN_CHANGE: "IP-CAN-Type AVP shall be provided in the same
//     request with the new value. The RAT-Type AVP, AN-Trusted AVP and
//     AN-GW-Address AVP shall also be provided when applicable".
//
// If neither is armed it returns ErrAccessChangeNotArmed without sending.
func (c *Client) SendCCRUAccessChange(ctx context.Context, p AccessChangeParams) (*CCAResult, error) {
	c.mu.Lock()
	st, ok := c.sessions[p.GxSessionID]
	var ratArmed, ipcanArmed bool
	var reqNum uint32
	if ok {
		ratArmed, ipcanArmed = st.triggers[eventTriggerRATChange], st.triggers[eventTriggerIPCANChange]
		if ratArmed || ipcanArmed {
			reqNum = st.nextRequestNumber
			st.nextRequestNumber++
		}
	}
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("gx: unknown Gx session %q", p.GxSessionID)
	}
	if !ratArmed && !ipcanArmed {
		return nil, ErrAccessChangeNotArmed
	}

	m := diam.NewRequest(gxCCCommandCode, gxApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(p.GxSessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(gxApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(ccRequestTypeUpdate))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(reqNum))
	if ipcanArmed {
		m.NewAVP(avpEventTrigger, avp.Mbit, vendor3GPP, datatype.Enumerated(eventTriggerIPCANChange))
		m.NewAVP(avpIPCANType, avp.Mbit, vendor3GPP, datatype.Enumerated(p.IPCANType))
		if p.ANGWAddress != nil {
			// Table 5.3.1: AN-GW-Address flags V (M must not be set).
			m.NewAVP(avpANGWAddress, 0, vendor3GPP, datatype.Address(p.ANGWAddress))
		}
	}
	if ratArmed {
		m.NewAVP(avpEventTrigger, avp.Mbit, vendor3GPP, datatype.Enumerated(eventTriggerRATChange))
	}
	if p.HasRATType {
		// Table 5.3.1: RAT-Type flags V (M must not be set).
		m.NewAVP(avpRATType, 0, vendor3GPP, datatype.Enumerated(p.RATType))
	}
	if p.HasANTrusted {
		m.NewAVP(avpANTrusted, avp.Mbit, vendor3GPP, datatype.Enumerated(p.ANTrusted))
	}

	resp, err := c.roundTrip(ctx, m)
	if err != nil {
		return nil, err
	}
	res, err := c.decodeCCA(resp, p.GxSessionID)
	if err == nil {
		c.mu.Lock()
		if st, ok := c.sessions[p.GxSessionID]; ok {
			applyEventTriggers(st, resp)
		}
		c.mu.Unlock()
	}
	return res, err
}

// applyEventTriggers updates st from the Event-Trigger AVPs of a CCA or
// RAR (§4.5.3 text quoted in sessionState's doc comment: a new complete
// list replaces the old; NO_EVENT_TRIGGERS clears it; none present leaves
// it as it was). Caller holds c.mu.
func applyEventTriggers(st *sessionState, m *diam.Message) {
	avps, _ := m.FindAVPs(avpEventTrigger, vendor3GPP)
	if len(avps) == 0 {
		return
	}
	st.triggers = map[uint32]bool{}
	for _, a := range avps {
		v, ok := a.Data.(datatype.Enumerated)
		if !ok || uint32(v) == eventTriggerNoEventTriggers {
			continue
		}
		st.triggers[uint32(v)] = true
	}
}

// SendCCRT sends a CCR-T (TS 29.212 §5.6.2, CC-Request-Type=
// TERMINATION_REQUEST) for gxSessionID, best-effort — matching
// internal/smf/dataplane.Provisioner.Release's fire-and-forget-after-the-
// fact philosophy: a session being deleted locally must not be blocked or
// rolled back by a slow/unreachable PCRF.
func (c *Client) SendCCRT(ctx context.Context, gxSessionID string) {
	// RFC 4006 §8.2: the CC-Request-Number continues from the session's
	// last request (audit L-8: it used to be fixed at 1, which collides
	// with a CCR-U's number).
	reqNum := uint32(1)
	c.mu.Lock()
	if st, ok := c.sessions[gxSessionID]; ok {
		reqNum = st.nextRequestNumber
		delete(c.sessions, gxSessionID)
	}
	c.mu.Unlock()
	m := diam.NewRequest(gxCCCommandCode, gxApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(gxSessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(gxApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(ccRequestTypeTerminate))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(reqNum))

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
	// Audit M-17: a second answer for the same Hop-by-Hop Identifier
	// (one already taken, its channel full) has no outstanding request
	// left — RFC 6733 §3: "An answer message that is received with an
	// unknown Hop-by-Hop Identifier MUST be discarded." A blocking send
	// here hung the handler, and go-diameter waits for its handlers
	// before closing the connection.
	select {
	case ch <- m:
	default:
		c.log.Warn("gx: duplicate answer discarded", "hop_by_hop_id", m.Header.HopByHopID, "end_to_end_id", m.Header.EndToEndID)
	}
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
	res.RemoveNames = chargingRuleRemoveNames(m)
	res.APNAMBR = apnAMBRFrom(m.AVP)
	return res, nil
}

// chargingRuleRemoveNames returns the Charging-Rule-Name values of m's
// Charging-Rule-Remove AVPs.
func chargingRuleRemoveNames(m *diam.Message) []string {
	var names []string
	removes, _ := m.FindAVPs(avpChargingRuleRemoveCode(), vendor3GPP)
	for _, rem := range removes {
		grp, ok := rem.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		ns, _ := findAllChildren(grp, avpChargingRuleName, vendor3GPP)
		for _, n := range ns {
			if s, ok := n.Data.(datatype.OctetString); ok {
				names = append(names, string(s))
			}
		}
	}
	return names
}

// handleRAR answers TS 29.212 §5.6.4's Re-Auth-Request. Per this
// package's hard scope boundary (doc.go), this is the SMF reacting to its
// own configured PCRF peer, never deciding policy itself: install/remove
// AVPs and the command-level APN-AMBR (§4.5.5.7) are parsed and handed to
// c.rar verbatim; internal/smf/gtpc's bearer binding applies them (audit
// M-3/M-15).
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
	removeNames = chargingRuleRemoveNames(m)
	c.mu.Lock()
	if st, ok := c.sessions[string(sid)]; ok {
		applyEventTriggers(st, m)
	}
	c.mu.Unlock()

	resultCode := uint32(diameterSuccess)
	if c.rar != nil {
		resultCode = c.rar.HandleReAuth(string(sid), ReAuth{Install: install, RemoveNames: removeNames, APNAMBR: apnAMBRFrom(m.AVP)})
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
