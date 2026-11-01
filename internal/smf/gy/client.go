package gy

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
)

// gyApplicationID/gyCCCommandCode and the CC-Request-Type/AVP-code
// constants below are RFC 4006's base Diameter Credit-Control Application
// values, which TS 32.299 Rel-15 §4.1.1/§7.1.12 confirms Gy reuses
// without redefinition ("Gy reference point... based on Ro interface...
// specified in TS 32.251" — Ro/Gy both being the base DCCA). Extracted
// and quoted in docs/compliance/phase10b-gy-ocs-client.md's Step 1:
//
//   - Auth-Application-Id = 4: RFC 4006 §12.1/Table (also TS 32.299
//     §7.1.6, "The Auth-Application-Id AVP (AVP code 258) shall contain
//     the value of 4 as defined in RFC 4006 [402]").
//   - CC (Credit-Control) Command-Code = 272: RFC 4006 §3.
//   - CC-Request-Number = AVP code 415, CC-Request-Type = AVP code 416,
//     values INITIAL_REQUEST=1/UPDATE_REQUEST=2/TERMINATION_REQUEST=3
//     (RFC 4006 §8.2/§8.3, docs/specs/rfc4006.txt lines 3103/3210-3260).
//   - Multiple-Services-Credit-Control=456, Granted-Service-Unit=431,
//     Requested-Service-Unit=437, Used-Service-Unit=446, Rating-Group=432,
//     Service-Identifier=439, CC-Total-Octets=421, CC-Input-Octets=412,
//     CC-Output-Octets=414 (RFC 4006's master AVP table,
//     docs/specs/rfc4006.txt lines ~3080-3190) — independently
//     cross-checked against github.com/fiorix/go-diameter/v4's own
//     diam/avp/codes.go constants (see doc.go), which define the
//     identical values.
//   - Service-Context-Id = "15.32251@3gpp.org": TS 32.299 §7.1.12 —
//     "32251@3gpp.org for PS charging", with the minimum required format
//     "Release"."service-context"@"domain" — Release 15 for this
//     project's baseline.
const (
	gyApplicationID = 4
	gyCCCommandCode = 272
	diameterSuccess = 2001

	ccRequestTypeInitial   = 1
	ccRequestTypeUpdate    = 2
	ccRequestTypeTerminate = 3

	serviceContextID = "15.32251@3gpp.org"

	// ratingGroupDefault is this project's single, fixed Rating-Group for
	// all charged traffic (TS 32.299 §7.1.13 defers Service-Identifier's
	// meaning to "the middle-tier specification" — out of scope; this
	// project does not implement per-service/per-flow charging, only one
	// aggregate volume quota per session, matching Stage C Phase 10's PFCP
	// URR scope cut of exactly one URR per session's default bearer). A
	// documented scope cut, not a spec-mandated value — see the
	// compliance doc's DEFERRED findings.
	ratingGroupDefault = 1
)

// Config is this client's Gy-application identity/timing configuration,
// mirroring internal/smf/gx.Config's shape exactly. Peer connectivity
// (addresses, transport, retry, QoS) lives on the shared
// internal/diameter/peer.Manager passed to New, not here — as of the
// Stage C fix-up documented in
// docs/compliance/phase10d-unified-diameter-manager.md, Gy shares that
// Manager (and its one peer list, one CER/CEA handshake per peer) with
// internal/smf/gx rather than running an independent connection stack.
// Whether the OCS and PCRF are the same physical peer or genuinely
// different ones is immaterial here: SelectPeer only ever routes a Gy
// request to a peer that actually advertised Gy's Application-Id in its
// own CER, regardless of how many peers are configured or which node(s)
// they are.
type Config struct {
	OriginHost, OriginRealm string
	DestinationRealm        string
	RequestTimeoutSeconds   int
}

// Client is this SMF's Gy Diameter Online Charging client (TS 32.299,
// based on RFC 4006's Diameter Credit-Control Application, Network
// Element = client role). See doc.go for the hard client-only scope
// boundary.
type Client struct {
	cfg   Config
	log   *slog.Logger
	dp    *dict.Parser
	peers *peer.Manager

	mu      sync.Mutex
	pending map[uint32]chan *diam.Message // keyed by HopByHopID
}

// New constructs a Client registered on peers (an existing,
// already-constructed internal/diameter/peer.Manager — shared with
// internal/smf/gx if Gx is also enabled). New does not start peers'
// connect loop — the caller starts/closes the shared Manager itself
// (once, regardless of how many applications registered on it), not this
// Client. No custom AVP dictionary load is needed (see doc.go) —
// dict.Default already has everything Gy uses.
func New(peers *peer.Manager, cfg Config, log *slog.Logger) (*Client, error) {
	c := &Client{cfg: cfg, log: log, dp: dict.Default, peers: peers, pending: make(map[uint32]chan *diam.Message)}
	c.peers.EnableApplication(0, gyApplicationID) // vendor 0: base (non-3GPP-vendor-specific) application
	c.peers.Handle(diam.CommandIndex{AppID: gyApplicationID, Code: gyCCCommandCode, Request: false}, diam.HandlerFunc(c.handleCCA))
	return c, nil
}

// Peers exposes the shared Manager for OAM reporting.
func (c *Client) Peers() []peer.PeerStatus { return c.peers.Snapshot() }

// CCRIParams is what SendCCRI needs to build a CCR-I.
type CCRIParams struct {
	IMSI                 string
	APN                  string
	UEIP                 net.IP
	RequestedTotalOctets uint64
}

// CCAResult is a CCA's decoded content this package's caller needs —
// shared shape for CCA-I/CCA-U (CCA-T's Result-Code alone is the only
// field callers of SendCCRT look at, via this same struct).
type CCAResult struct {
	// GySessionID is the Diameter Session-Id this Gy session was
	// established under — pass to SendCCRU/SendCCRT to continue/terminate
	// it. Empty if ResultCode != 2001 (no session was actually
	// established, or a CCA-U/CCA-T reusing an existing session).
	GySessionID        string
	ResultCode         uint32
	HasGrant           bool
	GrantedTotalOctets uint64
	// ValidityTime (audit C-4) is the MSCC's Validity-Time, 0 if absent.
	// RFC 4006 §8.33: "The value field of the Validity-Time AVP is given
	// in seconds."
	ValidityTime time.Duration
	// FinalUnit (audit C-4) is the MSCC's Final-Unit-Indication, nil if
	// absent. TS 32.299's CCA profile carries it in the MSCC only
	// (command level: "Not used in 3GPP, see
	// Multiple-Services-Credit-Control").
	FinalUnit *FinalUnit
}

// FinalUnitAction is RFC 4006 §8.35's Final-Unit-Action: "TERMINATE 0",
// "REDIRECT 1", "RESTRICT_ACCESS 2".
type FinalUnitAction uint32

const (
	FinalUnitTerminate      FinalUnitAction = 0
	FinalUnitRedirect       FinalUnitAction = 1
	FinalUnitRestrictAccess FinalUnitAction = 2
)

// Redirect-Address-Type values, RFC 4006 §8.38: "IPv4 Address 0", "IPv6
// Address 1", "URL 2", "SIP URI 3".
const (
	RedirectAddressIPv4   = 0
	RedirectAddressIPv6   = 1
	RedirectAddressURL    = 2
	RedirectAddressSIPURI = 3
)

// FinalUnit is a decoded Final-Unit-Indication (RFC 4006 §8.34):
//
//	Final-Unit-Indication ::= < AVP Header: 430 >
//	                          { Final-Unit-Action }
//	                         *[ Restriction-Filter-Rule ]
//	                         *[ Filter-Id ]
//	                          [ Redirect-Server ]
type FinalUnit struct {
	Action           FinalUnitAction
	RestrictionRules []string // Restriction-Filter-Rule, IPFilterRule text
	FilterIDs        []string // Filter-Id (RFC 7155 §4.4.7), names of locally configured filter lists
	// HasRedirect/RedirectAddressType/RedirectAddress is the
	// Redirect-Server (§8.37: "{ Redirect-Address-Type } {
	// Redirect-Server-Address }").
	HasRedirect         bool
	RedirectAddressType uint32
	RedirectAddress     string
}

// SendCCRI sends a CCR-I (RFC 4006 §5.6.2 pattern, CC-Request-Type=
// INITIAL_REQUEST per TS 32.299's reuse) and waits for the matching CCA
// or ctx/timeout. Mirrors internal/smf/gx.Client.SendCCRI's structure.
func (c *Client) SendCCRI(ctx context.Context, p CCRIParams) (*CCAResult, error) {
	sessionID := newSessionID(c.cfg.OriginHost)
	m := c.newCCR(sessionID, ccRequestTypeInitial, 0)
	m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(1)), // RFC 4006 §8.47: END_USER_IMSI
			diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String(p.IMSI)),
		},
	})
	m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String(p.APN))
	if p.UEIP != nil {
		m.NewAVP(avp.FramedIPAddress, avp.Mbit, 0, datatype.Address(p.UEIP))
	}
	m.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.RatingGroup, avp.Mbit, 0, datatype.Unsigned32(ratingGroupDefault)),
			diam.NewAVP(avp.RequestedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(p.RequestedTotalOctets))},
			}),
		},
	})

	resp, err := c.roundTrip(ctx, m)
	if err != nil {
		return nil, err
	}
	return c.decodeCCA(resp, sessionID)
}

// CCRUParams is what SendCCRU needs to build a CCR-U — reports usage
// consumed against the previous grant and requests a new one, driven by
// this SMF's PFCP Session Report (Stage C Phase 10's URR polling, see
// internal/smf/pfcpclient.ReportHandler).
type CCRUParams struct {
	GySessionID          string
	CCRequestNumber      uint32
	UsedTotalOctets      uint64
	RequestedTotalOctets uint64
	// NoUsed and NoRequested (audit C-4) drop Used-Service-Unit or
	// Requested-Service-Unit from the MSCC, for RFC 4006 §5.6.2's
	// graceful-termination interrogations: once the final units are used
	// "the credit-control client MUST NOT include any rating related AVP
	// in the request" (NoRequested), and at Validity-Time expiry the
	// request "does not include the Used-Service-Unit AVP, as there is no
	// allotted quota to report" (NoUsed).
	NoUsed, NoRequested bool
}

// SendCCRU sends a CCR-U (CC-Request-Type=UPDATE_REQUEST) reporting usage
// and requesting a new quota.
func (c *Client) SendCCRU(ctx context.Context, p CCRUParams) (*CCAResult, error) {
	m := c.newCCR(p.GySessionID, ccRequestTypeUpdate, p.CCRequestNumber)
	mscc := []*diam.AVP{diam.NewAVP(avp.RatingGroup, avp.Mbit, 0, datatype.Unsigned32(ratingGroupDefault))}
	if !p.NoUsed {
		mscc = append(mscc, diam.NewAVP(avp.UsedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{
			AVP: []*diam.AVP{diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(p.UsedTotalOctets))},
		}))
	}
	if !p.NoRequested {
		mscc = append(mscc, diam.NewAVP(avp.RequestedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{
			AVP: []*diam.AVP{diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(p.RequestedTotalOctets))},
		}))
	}
	m.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: mscc})
	resp, err := c.roundTrip(ctx, m)
	if err != nil {
		return nil, err
	}
	return c.decodeCCA(resp, p.GySessionID)
}

// SendCCRT sends a CCR-T (CC-Request-Type=TERMINATION_REQUEST) reporting
// final usage, best-effort — matching internal/smf/gx.Client.SendCCRT's
// fire-and-forget-after-the-fact philosophy: a session being deleted
// locally must not be blocked or rolled back by a slow/unreachable OCS.
func (c *Client) SendCCRT(ctx context.Context, gySessionID string, ccRequestNumber uint32, usedTotalOctets uint64) {
	m := c.newCCR(gySessionID, ccRequestTypeTerminate, ccRequestNumber)
	m.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.RatingGroup, avp.Mbit, 0, datatype.Unsigned32(ratingGroupDefault)),
			diam.NewAVP(avp.UsedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(usedTotalOctets))},
			}),
		},
	})
	if _, err := c.roundTrip(ctx, m); err != nil {
		c.log.Warn("gy: CCR-T failed (best-effort, session already torn down locally)", "gy_session_id", gySessionID, "error", err)
	}
}

// newCCR builds the mandatory-AVP skeleton every CCR shares (RFC 4006
// §5.6.2's Message Format ABNF, quoted in the compliance doc): Session-Id,
// Origin-Host/Realm, Destination-Realm, Auth-Application-Id,
// Service-Context-Id ({ } mandatory — RFC 4006 requires it, unlike Gx
// which does not send it since TS 29.212's own CCR profile omits it),
// CC-Request-Type, CC-Request-Number.
func (c *Client) newCCR(sessionID string, requestType int32, requestNumber uint32) *diam.Message {
	m := diam.NewRequest(gyCCCommandCode, gyApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(gyApplicationID))
	m.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String(serviceContextID))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(requestType))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(requestNumber))
	return m
}

// roundTrip selects a Ready Gy-application peer via internal/diameter/peer,
// reporting a write failure so Manager can fail over to another
// configured peer immediately — mirrors internal/smf/gx.Client.roundTrip
// exactly.
func (c *Client) roundTrip(ctx context.Context, m *diam.Message) (*diam.Message, error) {
	selected, err := c.peers.SelectPeer(gyApplicationID, c.cfg.DestinationRealm)
	if err != nil {
		return nil, fmt.Errorf("gy: %w", err)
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
		return nil, fmt.Errorf("gy: write request to peer %s: %w", selected.Name, err)
	}
	timeout := time.Duration(c.cfg.RequestTimeoutSeconds) * time.Second
	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("gy: request to peer %s timed out after %s", selected.Name, timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) handleCCA(_ diam.Conn, m *diam.Message) {
	c.mu.Lock()
	ch, ok := c.pending[m.Header.HopByHopID]
	c.mu.Unlock()
	if !ok {
		c.log.Warn("gy: received CCA with no matching pending request", "hop_by_hop_id", m.Header.HopByHopID)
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
		c.log.Warn("gy: duplicate answer discarded", "hop_by_hop_id", m.Header.HopByHopID, "end_to_end_id", m.Header.EndToEndID)
	}
}

// decodeCCA extracts Result-Code and, from the first
// Multiple-Services-Credit-Control AVP (RFC 4006 §8.16: "[
// Granted-Service-Unit ] ... [ Validity-Time ] [ Result-Code ] [
// Final-Unit-Indication ]"), the granted CC-Total-Octets, Validity-Time,
// Final-Unit-Indication and the MSCC's own Result-Code. A failing MSCC
// Result-Code (e.g. 4012 DIAMETER_CREDIT_LIMIT_REACHED for the rating
// group) under a successful command-level one is the effective result for
// this SMF's single rating group (audit C-4).
func (c *Client) decodeCCA(m *diam.Message, sessionID string) (*CCAResult, error) {
	res := &CCAResult{}
	rcAVP, err := m.FindAVP(avp.ResultCode, 0)
	if err != nil {
		return nil, fmt.Errorf("gy: CCA missing mandatory Result-Code: %w", err)
	}
	rc, ok := rcAVP.Data.(datatype.Unsigned32)
	if !ok {
		return nil, fmt.Errorf("gy: Result-Code has unexpected AVP data type %T", rcAVP.Data)
	}
	res.ResultCode = uint32(rc)
	if res.ResultCode != diameterSuccess {
		return res, nil
	}
	res.GySessionID = sessionID

	msccAVP, err := m.FindAVP(avp.MultipleServicesCreditControl, 0)
	if err != nil {
		// C in the CCA ABNF — absent is valid (e.g. a CCA-T has nothing
		// left to grant).
		return res, nil
	}
	mscc, ok := msccAVP.Data.(*diam.GroupedAVP)
	if !ok {
		return res, nil
	}
	for _, a := range mscc.AVP {
		switch a.Code {
		case avp.GrantedServiceUnit:
			gsu, ok := a.Data.(*diam.GroupedAVP)
			if !ok {
				continue
			}
			for _, g := range gsu.AVP {
				if g.Code != avp.CCTotalOctets {
					continue
				}
				if total, ok := g.Data.(datatype.Unsigned64); ok {
					res.HasGrant = true
					res.GrantedTotalOctets = uint64(total)
				}
			}
		case avp.ValidityTime:
			if v, ok := a.Data.(datatype.Unsigned32); ok {
				res.ValidityTime = time.Duration(v) * time.Second
			}
		case avp.ResultCode:
			if v, ok := a.Data.(datatype.Unsigned32); ok && uint32(v) != diameterSuccess {
				res.ResultCode = uint32(v)
			}
		case avp.FinalUnitIndication:
			fu, err := decodeFinalUnit(a)
			if err != nil {
				return nil, err
			}
			res.FinalUnit = fu
		}
	}
	return res, nil
}

// decodeFinalUnit decodes a Final-Unit-Indication (RFC 4006 §8.34).
// "The Final-Unit-Action AVP ... MUST always be present if the
// Final-Unit-Indication AVP is included in a command." An unknown action
// value is kept as is: §8.35 makes TERMINATE "the default handling,
// applicable whenever the credit-control client receives an unsupported
// Final-Unit-Action value", which the caller applies.
func decodeFinalUnit(a *diam.AVP) (*FinalUnit, error) {
	g, ok := a.Data.(*diam.GroupedAVP)
	if !ok {
		return nil, fmt.Errorf("gy: Final-Unit-Indication is not grouped")
	}
	fu := &FinalUnit{}
	hasAction := false
	for _, c := range g.AVP {
		switch c.Code {
		case avp.FinalUnitAction:
			if v, ok := c.Data.(datatype.Enumerated); ok {
				fu.Action, hasAction = FinalUnitAction(v), true
			}
		case avp.RestrictionFilterRule:
			fu.RestrictionRules = append(fu.RestrictionRules, string(c.Data.Serialize()))
		case avp.FilterID:
			fu.FilterIDs = append(fu.FilterIDs, string(c.Data.Serialize()))
		case avp.RedirectServer:
			rs, ok := c.Data.(*diam.GroupedAVP)
			if !ok {
				continue
			}
			for _, r := range rs.AVP {
				switch r.Code {
				case avp.RedirectAddressType:
					if v, ok := r.Data.(datatype.Enumerated); ok {
						fu.RedirectAddressType = uint32(v)
						fu.HasRedirect = true
					}
				case avp.RedirectServerAddress:
					fu.RedirectAddress = string(r.Data.Serialize())
				}
			}
		}
	}
	if !hasAction {
		return nil, fmt.Errorf("gy: Final-Unit-Indication without Final-Unit-Action (RFC 4006 §8.34)")
	}
	if fu.HasRedirect && fu.RedirectAddress == "" {
		fu.HasRedirect = false
	}
	return fu, nil
}

var sessionIDCounter uint32

// newSessionID builds a Diameter Session-Id per RFC 6733 §8.8 — see
// internal/smf/gx's identically-named function's doc comment for the
// format/uniqueness rationale this mirrors.
func newSessionID(originHost string) string {
	var randBuf [4]byte
	_, _ = rand.Read(randBuf[:])
	low := atomic.AddUint32(&sessionIDCounter, 1)<<8 | uint32(randBuf[0])
	return fmt.Sprintf("%s;%d;%d", originHost, uint32(time.Now().Unix()), low)
}
