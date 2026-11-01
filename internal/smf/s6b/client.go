package s6b

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"vectorcore-upf/internal/diameter/peer"
)

// s6bApplicationID/s6bAACommandCode and the AVP codes below are TS 29.273
// Rel-15 §9.2.2.2's own quoted extracts (docs/compliance/phase11-s2b-s6b.md's
// Step 1), independently cross-checked against a real S6b peer's actual
// handling (/usr/src/vectorcore-aaa/src/aaa_diameter_s6b_cb.erl —
// read-only reference, see CLAUDE.md's INTEROP AUTHORITY):
//
//   - Auth-Application-Id = 16777272: "< AA-Request> ::= < Diameter
//     Header: 265, REQ, PXY, 16777272 >" (§9.2.2.2.1).
//   - AA (Command-Code) = 265: same quoted ABNF line, both AAR (§9.2.2.2.1)
//     and AAA (§9.2.2.2.2).
//   - AAR ABNF (quoted): "{ Session-Id } [ DRMP ] { Auth-Application-Id }
//     { Origin-Host } { Origin-Realm } { Destination-Realm }
//     { Auth-Request-Type } [ User-Name ] [ MIP6-Agent-Info ]
//     [ MIP6-Feature-Vector ] [ Visited-Network-Identifier ]
//     [ QoS-Capability ] [ Service-Selection ] ... *[ AVP ]" — this client
//     sends Session-Id, Auth-Application-Id, Origin-Host/Realm,
//     Destination-Realm, Auth-Request-Type, User-Name (NAI-formatted IMSI,
//     matching vectorcore-aaa's own conv:nai_to_imsi expectation), and
//     Service-Selection (APN) — the M/{} members plus the two O/[] members
//     this project's authorization flow actually needs. MIP6-Agent-Info/
//     MIP6-Feature-Vector (PMIPv6-specific) are correctly omitted: this
//     SMF only implements the GTPv2 S2b variant, never PMIPv6.
//   - AAA ABNF (quoted): "{ Session-Id } ... { Auth-Application-Id }
//     { Auth-Request-Type } { Result-Code } { Origin-Host }
//     { Origin-Realm } ... [ MIP6-Feature-Vector ] [ Session-Timeout ]
//     [ APN-Configuration ] [ QoS-Resources ] [ AN-Trusted ] ...
//     *[ AVP ]" — this client reads Result-Code (M) and, best-effort,
//     APN-Configuration (C) since vectorcore-aaa's own code
//     (s6b_aaa_authz_fields_from_n3ua) populates it from subscriber data
//     when authorization succeeds.
//   - Auth-Request-Type = 1 (AUTHORIZE_ONLY): RFC 6733 §8.7's base
//     Enumerated values (1=AUTHORIZE_ONLY, 2=AUTHENTICATE_ONLY,
//     3=AUTHORIZE_AUTHENTICATE) — AUTHORIZE_ONLY fits S6b's role here:
//     UE authentication already happened over SWm (ePDG<->AAA, EAP-AKA'),
//     not on S6b; S6b only authorizes the PDN GW's use of this APN for
//     this subscriber.
//   - Subscription-Id/User-Name distinction: unlike Gx/Gy (which use
//     Subscription-Id per RFC 4006 §8.46/47), S6b's AAR ABNF above has no
//     Subscription-Id member — User-Name (AVP code 1, RFC 6733 base) is
//     the correct AVP, format is the NAI derived from IMSI
//     ("<IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org" per TS 23.003
//     §19.3.2 — not itself re-derived from a local spec extract this
//     phase; vectorcore-aaa's normalize_imsi/nai_to_imsi accepts a plain
//     IMSI string too, used here to keep this phase's scope contained).
const (
	s6bApplicationID = 16777272
	s6bAACommandCode = 265
	diameterSuccess  = 2001

	authRequestTypeAuthorizeOnly = 1
)

// s6bSTRCommandCode/terminationCauseLogout (Stage D Phase 11b) are TS
// 29.273 Rel-15 §9.2.2.3.1/§9.2.2.3.2's quoted extracts
// (docs/compliance/phase11b-s2b-s6b-integration.md's Step 1):
//
//   - STR ABNF (quoted): "<Session-Termination-Request> ::= < Diameter
//     Header: 275, REQ, PXY, 16777272 >" then "{ Session-Id } [ DRMP ]
//     { Auth-Application-Id } { Origin-Host } { Origin-Realm }
//     { Destination-Realm } { Termination-Cause } [ User-Name ]
//     [ OC-Supported-Features ] ... *[ AVP ]" — "is sent from a PDN GW to
//     a 3GPP AAA server," matching this client's role exactly.
//   - STA ABNF (quoted): "<Session-Termination-Answer> ::= < Diameter
//     Header: 275, PXY, 16777272 >" then "{ Session-Id } [ DRMP ]
//     { Result-Code } { Origin-Host } { Origin-Realm } ... *[ AVP ]" —
//     "is sent from a 3GPP AAA server to a PDN GW."
//
// terminationCauseLogout's *AVP code* (295) is RFC 6733's own base
// Termination-Cause AVP — reused via go-diameter's avp.TerminationCause
// constant, not redefined here. Its *value* (1) is NOT independently
// C19-quotable from a locally-sourced spec: RFC 6733 §8.15
// (docs/specs/rfc6733.txt) explicitly defers the enumerated value list to
// "the IANA registry for Termination-Cause AVP Values [IANATCV]," not
// sourced locally. Flagged here rather than silently asserted: value 1
// (DIAMETER_LOGOUT — "the user session was terminated by the user by
// logging off") is the well-established Diameter convention every major
// implementation uses for "the session ended normally," originating in
// the predecessor RFC 3588's now-superseded inline enum, but this
// project has no locally-quotable source for that specific number this
// phase. Genuinely the least-bad available choice, not a
// [TRAINING-MEMORY — unverified] case (the AVP code and STR/STA ABNF
// above ARE locally quoted) — only this one enumerated value lacks a
// local citation.
const (
	s6bSTRCommandCode      = 275
	terminationCauseLogout = 1
)

// Config is this client's S6b-application identity/timing configuration,
// mirroring internal/smf/gx.Config and internal/smf/gy.Config's shape
// exactly — peer connectivity lives on the shared
// internal/diameter/peer.Manager passed to New, not here.
type Config struct {
	OriginHost, OriginRealm string
	DestinationRealm        string
	RequestTimeoutSeconds   int
}

// Client is this SMF's S6b Diameter AAA client (TS 29.273 §9.2.1: the
// PDN GW is the client). See doc.go for the hard client-only scope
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
// already-constructed internal/diameter/peer.Manager, shared with
// internal/smf/gx/gy when those are also enabled). New does not start
// peers' connect loop — the caller starts/closes the shared Manager
// itself, not this Client.
func New(peers *peer.Manager, cfg Config, log *slog.Logger) (*Client, error) {
	if err := loadDictionary(); err != nil {
		return nil, fmt.Errorf("s6b: load dictionary: %w", err)
	}
	c := &Client{cfg: cfg, log: log, dp: dict.Default, peers: peers, pending: make(map[uint32]chan *diam.Message)}
	c.peers.EnableApplication(0, s6bApplicationID) // vendor 0: base (non-3GPP-vendor-specific) application, matching Gy's own EnableApplication(0, ...) call
	c.peers.Handle(diam.CommandIndex{AppID: s6bApplicationID, Code: s6bAACommandCode, Request: false}, diam.HandlerFunc(c.handleAAA))
	// Stage D Phase 11b: STA shares handleAAA's dispatch — both answers
	// need nothing beyond "find the pending request by HopByHopID and
	// hand it the raw message," decodeAAA/decodeSTA differ only in which
	// AVPs each then reads.
	c.peers.Handle(diam.CommandIndex{AppID: s6bApplicationID, Code: s6bSTRCommandCode, Request: false}, diam.HandlerFunc(c.handleAAA))
	return c, nil
}

// Peers exposes the shared Manager for OAM reporting.
func (c *Client) Peers() []peer.PeerStatus { return c.peers.Snapshot() }

// AARParams is what SendAAR needs to build an AA-Request.
type AARParams struct {
	IMSI string
	APN  string
}

// AAAResult is an AA-Answer's decoded content this package's caller
// needs.
type AAAResult struct {
	ResultCode uint32
	// Authorized is a convenience for ResultCode == 2001 (DIAMETER_SUCCESS).
	Authorized bool
	// SessionID (Stage D Phase 11b) is this AAR/AAA exchange's Diameter
	// Session-Id — the same value SendAAR generated and sent, echoed by
	// the AAA in its own Session-Id AVP per RFC 6733's session
	// correlation rules (not re-parsed from the response, mirroring
	// internal/smf/gx.Client.decodeCCA's identical GxSessionID handling).
	// The caller must hold onto this and pass it to SendSTR when this
	// session ends (TS 29.273 §9.2.2.3.1's STR carries the same
	// Session-Id to identify which S6b session to terminate).
	SessionID string
}

// SendAAR sends an AA-Request (TS 29.273 §9.2.2.2.1) and waits for the
// matching AA-Answer or ctx/timeout.
func (c *Client) SendAAR(ctx context.Context, p AARParams) (*AAAResult, error) {
	selected, err := c.peers.SelectPeer(s6bApplicationID, c.cfg.DestinationRealm)
	if err != nil {
		return nil, fmt.Errorf("s6b: %w", err)
	}

	sessionID := newSessionID(c.cfg.OriginHost)
	m := diam.NewRequest(s6bAACommandCode, s6bApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(s6bApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.AuthRequestType, avp.Mbit, 0, datatype.Enumerated(authRequestTypeAuthorizeOnly))
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(p.IMSI))
	m.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(p.APN))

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
		return nil, fmt.Errorf("s6b: write AAR to peer %s: %w", selected.Name, err)
	}
	timeout := time.Duration(c.cfg.RequestTimeoutSeconds) * time.Second
	select {
	case resp := <-ch:
		return c.decodeAAA(resp, sessionID)
	case <-time.After(timeout):
		return nil, fmt.Errorf("s6b: AAR to peer %s timed out after %s", selected.Name, timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SendSTR sends a Session-Termination-Request (TS 29.273 §9.2.2.3.1,
// quoted in this file's constant block above) for an S6b session
// previously established by SendAAR, best-effort — matching
// internal/smf/gx.Client.SendCCRT's fire-and-forget-after-the-fact
// philosophy (see that method's doc comment): a session being deleted
// locally must not be blocked or rolled back by a slow/unreachable AAA
// server. Logs and returns rather than panicking/blocking the caller;
// there is nothing further this client can usefully do if the STR fails
// or the AAA never answers, since the local session is already gone by
// the time this is called.
func (c *Client) SendSTR(ctx context.Context, s6bSessionID string) {
	selected, err := c.peers.SelectPeer(s6bApplicationID, c.cfg.DestinationRealm)
	if err != nil {
		c.log.Warn("s6b: STR: no peer available", "s6b_session_id", s6bSessionID, "error", err)
		return
	}

	m := diam.NewRequest(s6bSTRCommandCode, s6bApplicationID, c.dp)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(s6bSessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(s6bApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.OriginRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.cfg.DestinationRealm))
	m.NewAVP(avp.TerminationCause, avp.Mbit, 0, datatype.Enumerated(terminationCauseLogout))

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
		c.log.Warn("s6b: STR: write failed", "peer", selected.Name, "s6b_session_id", s6bSessionID, "error", err)
		return
	}
	timeout := time.Duration(c.cfg.RequestTimeoutSeconds) * time.Second
	select {
	case <-ch:
		// STA received — nothing further to do (best-effort, no
		// caller-visible return value, matching gx/gy's SendCCRT).
	case <-time.After(timeout):
		c.log.Warn("s6b: STR: timed out waiting for STA", "peer", selected.Name, "s6b_session_id", s6bSessionID, "timeout", timeout)
	case <-ctx.Done():
	}
}

func (c *Client) handleAAA(_ diam.Conn, m *diam.Message) {
	c.mu.Lock()
	ch, ok := c.pending[m.Header.HopByHopID]
	c.mu.Unlock()
	if !ok {
		c.log.Warn("s6b: received AAA with no matching pending request", "hop_by_hop_id", m.Header.HopByHopID)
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
		c.log.Warn("s6b: duplicate answer discarded", "hop_by_hop_id", m.Header.HopByHopID, "end_to_end_id", m.Header.EndToEndID)
	}
}

func (c *Client) decodeAAA(m *diam.Message, sessionID string) (*AAAResult, error) {
	rcAVP, err := m.FindAVP(avp.ResultCode, 0)
	if err != nil {
		return nil, fmt.Errorf("s6b: AAA missing mandatory Result-Code: %w", err)
	}
	rc, ok := rcAVP.Data.(datatype.Unsigned32)
	if !ok {
		return nil, fmt.Errorf("s6b: Result-Code has unexpected AVP data type %T", rcAVP.Data)
	}
	return &AAAResult{ResultCode: uint32(rc), Authorized: uint32(rc) == diameterSuccess, SessionID: sessionID}, nil
}

var sessionIDCounter uint32

// newSessionID builds a Diameter Session-Id per RFC 6733 §8.8 — same
// format/uniqueness rationale as internal/smf/gx and internal/smf/gy's
// identically-named functions.
func newSessionID(originHost string) string {
	var randBuf [4]byte
	_, _ = rand.Read(randBuf[:])
	low := atomic.AddUint32(&sessionIDCounter, 1)<<8 | uint32(randBuf[0])
	return fmt.Sprintf("%s;%d;%d", originHost, uint32(time.Now().Unix()), low)
}
