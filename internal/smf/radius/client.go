// Package radius implements the SMF's RADIUS accounting client (Stage C
// Phase 10c, RFC 2866 — docs/specs/rfc2866.txt, and RFC 2865 for the base
// attributes RFC 2866 §5.13's Table of Attributes borrows without
// redefining — docs/specs/rfc2865.txt). See
// docs/compliance/phase10c-radius-accounting.md for the full spec-review
// constant inventory.
//
// # Hard scope boundary: accounting client only, never a server
//
// RFC 2866 §1: "A Network Access Server (NAS) operates as a client of the
// RADIUS accounting server. The client is responsible for passing user
// accounting information to a designated RADIUS accounting server... The
// RADIUS accounting server is responsible for receiving the accounting
// request and returning a response to the client". This package only
// implements the NAS/client role: it sends Accounting-Request and waits
// for Accounting-Response. It never listens for inbound Accounting-Request
// packets and never acts as an accounting server for any other node —
// consistent with every other Diameter/RADIUS-facing package in this
// project (internal/smf/gx, internal/smf/gy): this SMF only ever reports
// its own accounting/charging events outward, never accepts them from a
// peer acting as a NAS itself.
//
// # Scope cut: Acct-Input-Octets / Acct-Output-Octets are not sent
//
// RFC 2866 §5.3/§5.4 define these as separate uplink ("received from the
// port") and downlink ("sent to the port") octet counters. This project's
// existing PFCP Usage Report plumbing (internal/upf/pfcpserver.PollURRs,
// Stage C Phase 10) only tracks a single combined total — see
// URR.BaselineBytes's doc comment and PollURRs' rawTotal/total variables,
// which sum uplink and downlink PDR byte counts together before the
// direction distinction is available to report. Splitting that would mean
// extending PollURRs' baseline-tracking to be per-direction (doubling its
// bookkeeping) — out of this phase's scope. Rather than attribute a
// fabricated uplink/downlink split to the single combined figure this
// project actually has, this package omits Acct-Input-Octets and
// Acct-Output-Octets entirely. Acct-Session-Time (duration) and
// Acct-Terminate-Cause are still sent on Stop, since neither needs a
// directional split.
//
// # Scope decision: usage attributes are Stop-only, per RFC 2866's literal text
//
// RFC 2866 §5.3, §5.4, §5.7, §5.8, §5.9, and §5.10 each state their
// attribute "can only be present in Accounting-Request records where the
// Acct-Status-Type is set to Stop" — a restriction stated in each
// attribute's own prose, not just its summary-table entry (§5.13's table
// only shows "0-1", a presence count, not a status-type gate). This
// project follows that literal text rather than assume RFC 2869's later,
// widely-implemented extension permitting usage reporting on
// Interim-Update too — RFC 2869 is not locally sourced, and per this
// project's own C16/C19 rules ("no spec constants from memory"), assuming
// its content without a local copy to quote would be exactly the kind of
// unverified claim those rules exist to prevent. Interim-Update in this
// implementation therefore carries only identifying attributes
// (Acct-Status-Type, Acct-Session-Id, User-Name, Framed-IP-Address,
// Called-Station-Id) — a liveness/duration checkpoint, not a usage report;
// full usage-adjacent attributes (Acct-Session-Time, Acct-Terminate-Cause)
// are reported once, at Stop.
package radius

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	goradius "layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

// Config is this client's server/transport configuration — see
// internal/config/smf.RadiusConfig, which this mirrors field-for-field.
type Config struct {
	ServerAddr     string
	Secret         string
	TimeoutSeconds int
}

// Client is the SMF's RADIUS accounting client toward one configured
// accounting server (RFC 2866 §1's "Client/Server Model" — this SMF is
// always the client/NAS role, see this package's doc comment).
type Client struct {
	addr    string
	secret  []byte
	timeout time.Duration
	gc      *goradius.Client
}

// New creates a Client. cfg.ServerAddr and cfg.Secret must be non-empty
// (internal/config/smf.Config.validate() already enforces this when
// radius.enabled is true; this is a defensive re-check, not the primary
// gate).
func New(cfg Config) (*Client, error) {
	if cfg.ServerAddr == "" {
		return nil, fmt.Errorf("radius: ServerAddr must be set")
	}
	if cfg.Secret == "" {
		return nil, fmt.Errorf("radius: Secret must be set")
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Client{
		addr:    cfg.ServerAddr,
		secret:  []byte(cfg.Secret),
		timeout: timeout,
		// Retry: RFC 2866 §2 leaves retry/backoff unspecified ("the topic
		// of current research"); 1s retransmit within the overall
		// per-call timeout below is this project's own implementation
		// choice, same as go-diameter's client defaults used elsewhere in
		// this project (internal/diameter/peer).
		gc: &goradius.Client{Retry: time.Second, MaxPacketErrors: 3},
	}, nil
}

// AccountingParams is the session-identifying data every Accounting-Request
// this client sends carries, regardless of Acct-Status-Type.
type AccountingParams struct {
	// ChargingID is the session's existing GTPv2-C Charging Id (TS 29.274
	// Rel-15 §8.29, already allocated per session — see
	// session.Session.ChargingID), reused as this RADIUS session's
	// Acct-Session-Id source rather than minting a second identifier.
	// Formatted per RFC 2866 §5.5's own suggested convention ("a string
	// with an 8-digit upper case hexadecimal number").
	ChargingID uint32
	IMSI       string
	APN        string
	UEIP       netip.Addr
}

// StopParams extends AccountingParams with the Stop-only attributes RFC
// 2866 §5.7/§5.10 define (see this package's doc comment on why these are
// Stop-only, not also sent on Interim-Update).
type StopParams struct {
	AccountingParams
	// SessionSeconds is RFC 2866 §5.7's Acct-Session-Time — "how many
	// seconds the user has received service for". Computed by the caller
	// from session.Session.EstablishedAt.
	SessionSeconds uint32
	// TerminateCause is RFC 2866 §5.10's Acct-Terminate-Cause value (1-18,
	// see that section's table). 0 means "omit the attribute" — this
	// project does not always have a specific cause to report (e.g. a
	// re-attach eviction is closer to "NAS Request" (10) than any more
	// specific value; the caller decides, this client does not guess).
	TerminateCause uint32
}

// SendStart sends an Accounting-Request with Acct-Status-Type=Start (RFC
// 2866 §5.1, value 1), at session establishment.
func (c *Client) SendStart(ctx context.Context, p AccountingParams) error {
	return c.send(ctx, rfc2866.AcctStatusType_Value_Start, p, nil)
}

// SendInterimUpdate sends an Accounting-Request with
// Acct-Status-Type=Interim-Update (RFC 2866 §5.1, value 3). Per this
// package's doc comment, carries no usage attributes — identifying
// attributes only.
func (c *Client) SendInterimUpdate(ctx context.Context, p AccountingParams) error {
	return c.send(ctx, rfc2866.AcctStatusType_Value_InterimUpdate, p, nil)
}

// SendStop sends an Accounting-Request with Acct-Status-Type=Stop (RFC
// 2866 §5.1, value 2), at session teardown, including sp's Stop-only
// attributes.
func (c *Client) SendStop(ctx context.Context, sp StopParams) error {
	return c.send(ctx, rfc2866.AcctStatusType_Value_Stop, sp.AccountingParams, &sp)
}

func (c *Client) send(ctx context.Context, status rfc2866.AcctStatusType, p AccountingParams, sp *StopParams) error {
	pkt := goradius.New(goradius.CodeAccountingRequest, c.secret)

	if err := rfc2866.AcctStatusType_Set(pkt, status); err != nil {
		return fmt.Errorf("radius: set Acct-Status-Type: %w", err)
	}
	// RFC 2866 §5.5: "An Accounting-Request packet MUST have an
	// Acct-Session-Id" — mandatory on every record, not just Stop.
	if err := rfc2866.AcctSessionID_SetString(pkt, fmt.Sprintf("%08X", p.ChargingID)); err != nil {
		return fmt.Errorf("radius: set Acct-Session-Id: %w", err)
	}
	if p.IMSI != "" {
		if err := rfc2865.UserName_SetString(pkt, p.IMSI); err != nil {
			return fmt.Errorf("radius: set User-Name: %w", err)
		}
	}
	if p.UEIP.Is4() {
		if err := rfc2865.FramedIPAddress_Set(pkt, net.IP(p.UEIP.AsSlice())); err != nil {
			return fmt.Errorf("radius: set Framed-IP-Address: %w", err)
		}
	}
	if p.APN != "" {
		// Called-Station-Id (RFC 2865 §5.30, Type 30) is described there
		// as Access-Request-only, but RFC 2866 §5.13's Table of
		// Attributes explicitly lists it as valid ("0-1") in
		// Accounting-Request too — RFC 2866, the accounting spec, governs
		// Accounting-Request conditionality; RFC 2865's prose is scoped
		// to its own document's examples, not a restriction RFC 2866
		// inherits. Used here to carry the APN, following common RADIUS
		// practice for packet-data-network identification.
		if err := rfc2865.CalledStationID_SetString(pkt, p.APN); err != nil {
			return fmt.Errorf("radius: set Called-Station-Id: %w", err)
		}
	}

	if sp != nil {
		if err := rfc2866.AcctSessionTime_Set(pkt, rfc2866.AcctSessionTime(sp.SessionSeconds)); err != nil {
			return fmt.Errorf("radius: set Acct-Session-Time: %w", err)
		}
		if sp.TerminateCause != 0 {
			if err := rfc2866.AcctTerminateCause_Set(pkt, rfc2866.AcctTerminateCause(sp.TerminateCause)); err != nil {
				return fmt.Errorf("radius: set Acct-Terminate-Cause: %w", err)
			}
		}
	}

	sendCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	resp, err := c.gc.Exchange(sendCtx, pkt, c.addr)
	if err != nil {
		return fmt.Errorf("radius: Accounting-Request exchange: %w", err)
	}
	if resp.Code != goradius.CodeAccountingResponse {
		return fmt.Errorf("radius: unexpected response code %v, want Accounting-Response", resp.Code)
	}
	return nil
}
