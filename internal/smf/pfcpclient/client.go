// Package pfcpclient implements the SMF's PFCP client-side role per TS
// 29.244 Rel-15: Association Setup on startup, periodic Heartbeat,
// PDR+FAR+QER+URR Session Establishment/Modification/Deletion driven by
// the S5/S8-C session lifecycle (internal/smf/gtpc) and Gx RAR handling
// (internal/smf/gx), plus one UP-function-initiated exception — Session
// Report Request (Stage C Phase 10, see ReportHandler) — which this
// Client receives and acknowledges rather than sends.
package pfcpclient

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
)

// ntpEpochOffset is the number of seconds between the NTP epoch
// (1900-01-01 00:00:00 UTC) and the Unix epoch (1970-01-01 00:00:00 UTC),
// per TS 29.244 Rel-15 §8.2.65's reference to IETF RFC 5905 clause 6.
const ntpEpochOffset = 2208988800

// ReportHandler is the seam a Client's caller implements to act on a PFCP
// Session Report Request's Usage Report(s) (Stage C Phase 10) — as of
// Stage C Phase 10b, cmd/vectorcore-smf/main.go's installed handler feeds
// this into a real Gy CCR-U (see docs/compliance/phase10b-gy-ocs-client.md).
// cpSEID identifies the session (this Client's own F-SEID from Session
// Establishment) — see session.Manager.GetByCPSEID, added in Phase 10b for
// exactly this correlation. May be nil, in which case inbound Session
// Report Requests are still parsed and acknowledged (Cause=Accepted) but no
// caller-side action is taken — same "nil dependency = feature inert, not
// broken" convention used elsewhere in this project.
type ReportHandler func(cpSEID uint64, usageReports []*ie.IE)

// Client is the SMF's PFCP client toward the UPF.
type Client struct {
	conn      *transport.Conn
	log       *slog.Logger
	localIP   netip.Addr
	upfAddr   *net.UDPAddr
	startTime uint32 // NTP seconds, per TS 29.244 §8.2.65

	associated atomic.Bool
	// upFeatures (audit C-4) is the UP Function Features the UPF sent in
	// its Association Setup Response (TS 29.244 Table 7.4.4.2-1).
	upFeatures atomic.Uint32

	reportHandler atomic.Pointer[ReportHandler] // nil until SetReportHandler is called (Stage C Phase 10)

	// Audit H-1 (TS 23.007 Rel-15 §19A, §17.1A.4):
	//   - remoteTS is the UPF's Recovery Time Stamp, learnt from Heartbeat
	//     Request/Response (0: none stored yet). Only RunHeartbeat's loop
	//     and handleInbound touch it, so it is atomic.
	//   - lostHandler is called when the UPF has lost this SMF's sessions
	//     (see SetSessionsLostHandler).
	//   - recoverCh wakes RunHeartbeat's loop when a response reports Cause
	//     "No established PFCP Association" or a Heartbeat Request carries a
	//     newer Recovery Time Stamp.
	remoteTS    atomic.Uint32
	epoch       atomic.Uint64 // incremented by every successful Associate
	lostHandler atomic.Pointer[SessionsLostHandler]
	recoverCh   chan string
}

// SessionsLostHandler is called when every PFCP session this SMF had on
// the UPF is gone — the UPF restarted, reported that this SMF has no
// association, or stayed unreachable past the maximum path failure
// duration (audit H-1). The handler must release those sessions without
// PFCP signalling (there is nothing left on the UPF to delete) and return
// promptly; the Client re-associates after it returns. reason is for logs.
type SessionsLostHandler func(reason string)

// New creates a PFCP client bound to listen and targeting the UPF at
// upfAddr.
func New(listen string, t1Seconds, n1 int, localIP netip.Addr, upfAddrStr string, log *slog.Logger) (*Client, error) {
	conn, err := transport.Listen(listen, t1Seconds, n1, log)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: listen: %w", err)
	}
	upfAddr, err := net.ResolveUDPAddr("udp4", upfAddrStr)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("pfcpclient: resolve UPF address %q: %w", upfAddrStr, err)
	}
	c := &Client{
		conn:      conn,
		log:       log,
		localIP:   localIP,
		upfAddr:   upfAddr,
		startTime: uint32(time.Now().Unix() + ntpEpochOffset),
		recoverCh: make(chan string, 1),
	}
	// The UPF is the only PFCP peer this Client ever talks to, and it is
	// the only originator of an unsolicited (UP-function-initiated)
	// request — Session Report Request (Stage C Phase 10). Every other
	// PFCP exchange this Client performs is request/response with this
	// Client as the initiator, handled by transport.Conn.Send's own
	// response-matching, not this Handler.
	conn.SetHandler(c.handleInbound)
	return c, nil
}

// SetReportHandler installs the callback invoked for each Usage Report in
// an inbound Session Report Request (Stage C Phase 10) — see
// ReportHandler's doc comment.
func (c *Client) SetReportHandler(h ReportHandler) {
	c.reportHandler.Store(&h)
}

// SetSessionsLostHandler installs the callback for lost UPF sessions (see
// SessionsLostHandler). Call before RunHeartbeat.
func (c *Client) SetSessionsLostHandler(h SessionsLostHandler) {
	c.lostHandler.Store(&h)
}

func (c *Client) handleInbound(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	if hdr.MessageType == message.MsgTypeHeartbeatRequest {
		c.handleHeartbeatRequest(conn, addr, raw)
		return
	}
	if hdr.MessageType != message.MsgTypeSessionReportRequest {
		c.log.Warn("pfcpclient: unexpected inbound PFCP message type", "from", addr, "msg_type", hdr.MessageType)
		return
	}
	req, err := message.ParseSessionReportRequest(raw)
	if err != nil {
		c.log.Warn("pfcpclient: failed to parse Session Report Request", "from", addr, "error", err)
		return
	}
	// Acknowledge first: the handler may make an OCS (Gy CCR-U) round
	// trip, which must not hold the Session Report Response past the
	// UPF's own T1 retransmission timer. The report's content is
	// complete in the request, so nothing in the response depends on it.
	resp, err := message.MarshalSessionReportResponse(req.SequenceNumber, req.SEID, ie.CauseRequestAccepted)
	if err != nil {
		c.log.Error("pfcpclient: failed to marshal Session Report Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		c.log.Warn("pfcpclient: failed to send Session Report Response", "to", addr, "error", err)
	}
	if h := c.reportHandler.Load(); h != nil {
		(*h)(req.SEID, req.UsageReports)
	}
}

// Serve runs the PFCP receive loop until ctx is cancelled. Per rule C9,
// must be started before any Send()-driven call (Associate/Heartbeat/
// EstablishSession/DeleteSession) can receive a response.
func (c *Client) Serve(ctx context.Context) error {
	return c.conn.Serve(ctx)
}

// Close shuts down the PFCP client's listener.
func (c *Client) Close() error {
	return c.conn.Close()
}

// Associated reports whether the last Associate call succeeded. Used by
// the session lifecycle to fail fast (without a network round trip) when
// no association has ever been established.
func (c *Client) Associated() bool {
	return c.associated.Load()
}

// Associate performs PFCP Association Setup against the configured UPF
// per TS 29.244 Rel-15 §7.4.4.1/§7.4.4.2.
func (c *Client) Associate(ctx context.Context) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalAssociationSetupRequest(seq, ie.NewNodeIDIPv4(c.localIP), c.startTime)
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Association Setup Request: %w", err)
	}
	c.log.Info("PFCP: Association Setup Request", "upf", c.upfAddr, "seq", seq)
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Association Setup Request: %w", err)
	}
	resp, err := message.ParseAssociationSetupResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Association Setup Response: %w", err)
	}
	cause, err := resp.Cause.CauseValue()
	if err != nil {
		return fmt.Errorf("pfcpclient: decode Association Setup Response cause: %w", err)
	}
	if cause != ie.CauseRequestAccepted {
		c.associated.Store(false)
		return fmt.Errorf("pfcpclient: Association Setup rejected by %s: cause=%d", c.upfAddr, cause)
	}
	var feats ie.UPFeatures
	if resp.UPFunctionFeatures != nil {
		feats, _ = resp.UPFunctionFeatures.UPFunctionFeaturesValue()
	}
	c.upFeatures.Store(uint32(feats))
	c.epoch.Add(1)
	c.associated.Store(true)
	c.log.Info("PFCP: association established", "upf", c.upfAddr, "up_function_features", fmt.Sprintf("%#04x", uint16(feats)))
	return nil
}

// RejectedError is a PFCP request the UPF answered with a rejection Cause
// (audit M-8: the caller needs the Cause, e.g. "Session context not
// found" means a deletion has nothing left to delete).
type RejectedError struct {
	Op    string
	UPF   string
	Cause uint8
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("pfcpclient: %s rejected by %s: cause=%d", e.Op, e.UPF, e.Cause)
}

// Epoch identifies the current association: it changes with every
// successful Association Setup (audit M-8). The UPF deletes an old
// association's sessions when the association is set up again (TS 29.244
// Table 7.4.4.1-1 NOTE), and has none after a restart (TS 23.007 §19A).
func (c *Client) Epoch() uint64 { return c.epoch.Load() }

// UPFeatures returns the UP Function Features of the current association
// (audit C-4).
func (c *Client) UPFeatures() ie.UPFeatures { return ie.UPFeatures(c.upFeatures.Load()) }

// handleHeartbeatRequest answers the UPF's Heartbeat Request (audit H-1)
// — TS 29.244 Rel-15 §6.2.2.2: "A CP function or UP function shall be
// prepared to receive an Heartbeat Request at any time (even from unknown
// peers) and it shall reply with an Heartbeat Response." — and checks the
// UPF's Recovery Time Stamp in it (TS 23.007 Rel-15 §19A).
func (c *Client) handleHeartbeatRequest(conn *transport.Conn, addr *net.UDPAddr, raw []byte) {
	req, err := message.ParseHeartbeatRequest(raw)
	if err != nil {
		c.log.Warn("pfcpclient: failed to parse Heartbeat Request", "from", addr, "error", err)
		return
	}
	resp, err := message.MarshalHeartbeatResponse(req, c.startTime)
	if err != nil {
		c.log.Error("pfcpclient: failed to marshal Heartbeat Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		c.log.Warn("pfcpclient: failed to send Heartbeat Response", "to", addr, "error", err)
	}
	if addr.IP.Equal(c.upfAddr.IP) && addr.Port == c.upfAddr.Port {
		if ts, err := req.RecoveryTimeStamp.RecoveryTimeStampValue(); err == nil && c.observeRecoveryTS(ts) {
			c.wake("UPF restarted (newer Recovery Time Stamp in Heartbeat Request)")
		}
	}
}

// observeRecoveryTS applies TS 23.007 Rel-15 §19A to the UPF's Recovery
// Time Stamp and reports whether it shows a restart:
//   - "If no previous value was stored, the Recovery Time Stamp value
//     received in the Heartbeat Request or Response messages shall be
//     stored for the peer PFCP entity."
//   - "If the value of a Recovery Time Stamp previously stored for a peer
//     PFCP entity is smaller than the Recovery Time Stamp value received
//     ..., this indicates that the entity that sent the Heartbeat Request
//     or Response messages has restarted. The received, new Recovery Time
//     Stamp value shall be stored by the receiving entity, replacing the
//     value previously stored for the peer PFCP entity."
//   - "If the value ... previously stored ... is larger than the Recovery
//     Time Stamp value received ..., this indicates a possible race
//     condition (newer message arriving before the older one). The
//     received Sx node related message and the received new Recovery Time
//     Stamp value shall be discarded and an error may be logged."
//
// The Association Setup Response's value is not used: "A PFCP function
// shall ignore the Recovery Timestamp received in PFCP Association Setup
// Response message."
func (c *Client) observeRecoveryTS(ts uint32) (restarted bool) {
	for {
		prev := c.remoteTS.Load()
		switch {
		case prev == ts:
			return false
		case prev != 0 && ts < prev:
			c.log.Error("PFCP: older UPF Recovery Time Stamp discarded", "upf", c.upfAddr, "stored", prev, "received", ts)
			return false
		}
		if c.remoteTS.CompareAndSwap(prev, ts) {
			return prev != 0
		}
	}
}

// noteCause wakes RunHeartbeat when a UPF response says this SMF has no
// association — TS 23.007 Rel-15 §17.1A.4 NOTE: "The PGW-C can determine
// to reestablish the Sx Association if it receives the cause code "No
// established PFCP Association" in a response message". The UPF has then
// lost every session of this SMF (it restarted, or dropped the
// association after this SMF was unreachable).
//
// epoch is the association the request was sent under: a late answer to a
// request sent before the last Association Setup says nothing about the
// current association.
func (c *Client) noteCause(cause uint8, epoch uint64) {
	if cause == ie.CauseNoEstablishedAssociation && epoch == c.epoch.Load() {
		c.associated.Store(false)
		c.wake("UPF reports no established PFCP Association")
	}
}

// wake hands reason to RunHeartbeat's loop without blocking; one pending
// reason is enough, the loop recovers once for all of them.
func (c *Client) wake(reason string) {
	select {
	case c.recoverCh <- reason:
	default:
	}
}

// Heartbeat sends a PFCP Heartbeat Request to the UPF per TS 29.244
// Rel-15 §7.4.2.1/§7.4.2.2 and returns the UPF's Recovery Time Stamp from
// the response.
func (c *Client) Heartbeat(ctx context.Context) (uint32, error) {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalHeartbeatRequest(seq, c.startTime)
	if err != nil {
		return 0, fmt.Errorf("pfcpclient: marshal Heartbeat Request: %w", err)
	}
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return 0, fmt.Errorf("pfcpclient: send Heartbeat Request: %w", err)
	}
	resp, err := message.ParseHeartbeatResponse(respRaw)
	if err != nil {
		return 0, fmt.Errorf("pfcpclient: parse Heartbeat Response: %w", err)
	}
	ts, err := resp.RecoveryTimeStamp.RecoveryTimeStampValue()
	if err != nil {
		return 0, fmt.Errorf("pfcpclient: decode Heartbeat Response Recovery Time Stamp: %w", err)
	}
	return ts, nil
}

// RunHeartbeat keeps the association with the UPF alive until ctx is
// cancelled (audit H-1). Each interval it sends a Heartbeat Request, or an
// Association Setup Request while there is no association:
//   - The UPF answering with a newer Recovery Time Stamp means it
//     restarted and lost every session (TS 23.007 Rel-15 §17.1b.1 "all its
//     Session contexts and Sx associations affected by the failure become
//     invalid"): the sessions are released (SessionsLostHandler) and the
//     association is set up again (§17.1A.4: "immediately re-establish the
//     Sx association").
//   - An unanswered Heartbeat marks the path down — no new sessions are
//     attempted — but keeps the sessions: the UPF may still have them, and
//     a fresh Association Setup would delete them there (TS 29.244 Table
//     7.4.4.1-1 NOTE). TS 23.007 Rel-15 §20.2.9.2: "If the path to the
//     PGW-U is down, the PGW-C should handle this as PGW-U Failure without
//     Restart"; §20.2.1 allows keeping the PDN connections "during an
//     operator configurable maximum path failure duration. The network
//     node shall delete the maintained resources if the path is still down
//     when this duration expires." That duration is maxPathFailure (0:
//     delete at the first failure). When the path comes back with the same
//     Recovery Time Stamp, nothing was lost.
//   - A wake-up from noteCause or handleHeartbeatRequest is handled at
//     once, as a loss of every session.
func (c *Client) RunHeartbeat(ctx context.Context, interval, maxPathFailure time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var downSince time.Time // zero while the path is up
	needAssociation := !c.associated.Load()
	for {
		select {
		case <-ctx.Done():
			return
		case reason := <-c.recoverCh:
			c.sessionsLost(reason)
			needAssociation = true
		case <-ticker.C:
		}
		if needAssociation {
			if err := c.Associate(ctx); err != nil {
				c.log.Warn("PFCP: Association Setup failed", "upf", c.upfAddr, "error", err)
				continue
			}
			needAssociation, downSince = false, time.Time{}
			continue
		}
		sent := time.Now() // an outage starts no later than its first unanswered request
		ts, err := c.Heartbeat(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			if !downSince.IsZero() {
				c.log.Info("PFCP: path to UPF restored", "upf", c.upfAddr, "down_for", time.Since(downSince).Round(time.Second))
				downSince = time.Time{}
			}
			if c.observeRecoveryTS(ts) {
				c.sessionsLost("UPF restarted (newer Recovery Time Stamp in Heartbeat Response)")
				needAssociation = true
				continue
			}
			c.associated.Store(true)
			continue
		}
		c.associated.Store(false)
		if downSince.IsZero() {
			downSince = sent
		}
		down := time.Since(downSince)
		if down < maxPathFailure {
			c.log.Warn("PFCP: heartbeat to UPF failed — path down, sessions kept", "upf", c.upfAddr, "down_for", down.Round(time.Second), "error", err)
			continue
		}
		c.log.Error("PFCP: path to UPF down past the maximum path failure duration", "upf", c.upfAddr, "down_for", down.Round(time.Second))
		c.sessionsLost("path to UPF down past the maximum path failure duration")
		needAssociation = true
	}
}

// sessionsLost marks the association gone and hands the loss to the
// installed SessionsLostHandler.
func (c *Client) sessionsLost(reason string) {
	c.associated.Store(false)
	c.remoteTS.Store(0)
	c.log.Error("PFCP: UPF sessions lost — releasing them", "upf", c.upfAddr, "reason", reason)
	if h := c.lostHandler.Load(); h != nil {
		(*h)(reason)
	}
}

// EstablishSession sends a PFCP Session Establishment Request per TS
// 29.244 Rel-15 §7.5.2/§7.5.3. cpSEID is this SMF's own SEID for the new
// session (the caller allocates it, mirroring vectorcore-sgw's
// pfcpclient.EstablishSession, which likewise takes a caller-assigned
// CPFSEID rather than generating one internally).
type EstablishResult struct {
	UPSEID      uint64
	CreatedPDRs []*ie.IE
	// CreatedTrafficEndpoints (audit C-4): Table 7.5.3.1-1, present when
	// a Create Traffic Endpoint asked the UPF to allocate its F-TEID.
	CreatedTrafficEndpoints []*ie.IE
}

// EstablishSession's extra carries further request IEs, e.g. Create
// Traffic Endpoint (audit C-4).
func (c *Client) EstablishSession(ctx context.Context, cpSEID uint64, createPDRs, createFARs, createQERs, createURRs []*ie.IE, extra ...*ie.IE) (*EstablishResult, error) {
	if !c.associated.Load() {
		return nil, fmt.Errorf("pfcpclient: no established PFCP association with %s", c.upfAddr)
	}
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionEstablishmentRequest(seq, ie.NewNodeIDIPv4(c.localIP), ie.NewFSEID(cpSEID, c.localIP), createPDRs, createFARs, createQERs, createURRs, extra...)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: marshal Session Establishment Request: %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: send Session Establishment Request: %w", err)
	}
	resp, err := message.ParseSessionEstablishmentResponse(respRaw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: parse Session Establishment Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return nil, fmt.Errorf("pfcpclient: Session Establishment rejected by %s: cause=%d", c.upfAddr, cause)
	}
	// C11 (applied to PFCP): UP F-SEID validated present on success by
	// ParseSessionEstablishmentResponse already.
	upFSEID, err := resp.UPFSEID.FSEIDValue()
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: decode UP F-SEID: %w", err)
	}
	return &EstablishResult{UPSEID: upFSEID.SEID, CreatedPDRs: resp.CreatedPDRs, CreatedTrafficEndpoints: resp.CreatedTrafficEndpoints}, nil
}

// DeleteSession sends a PFCP Session Deletion Request per TS 29.244
// Rel-15 §7.5.6/§7.5.7. upSEID is the UPF's SEID from EstablishSession's
// result, used as the header SEID per §7.2.2.4.1.
//
// It returns the response's Usage Reports (type 79): the UPF's final
// per-URR usage since its last report — TS 29.244 Rel-15 §5.2.2.3.1 "At
// the PFCP session termination, the UP function shall indicate to the CP
// function, in the PFCP Session Deletion Response, the resources that have
// been consumed for each URR ... since the last usage report".
func (c *Client) DeleteSession(ctx context.Context, upSEID uint64) ([]*ie.IE, error) {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionDeletionRequest(seq, upSEID)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: marshal Session Deletion Request: %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: send Session Deletion Request: %w", err)
	}
	resp, err := message.ParseSessionDeletionResponse(respRaw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: parse Session Deletion Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return nil, &RejectedError{Op: "Session Deletion", UPF: c.upfAddr.String(), Cause: cause}
	}
	return resp.UsageReports, nil
}

// ModifySession sends a PFCP Session Modification Request per TS 29.244
// Rel-15 §7.5.4/§7.5.5. Not called by this phase's own session lifecycle
// (see package doc comment) — implemented and unit-tested so Stage B
// (dedicated bearers) has a working seam rather than building this from
// scratch later.
func (c *Client) ModifySession(ctx context.Context, upSEID uint64, updateFARs []*ie.IE) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionModificationRequest(seq, upSEID, updateFARs)
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Session Modification Request: %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request: %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("pfcpclient: Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return nil
}

// UpdateQER sends a PFCP Session Modification Request carrying a single
// Update QER (Stage C Phase 9b — RAR-driven default-bearer QoS
// re-provisioning), per TS 29.244 Rel-15 §7.5.4/§7.5.5, Table 7.5.4.5-1.
func (c *Client) UpdateQER(ctx context.Context, upSEID uint64, updateQER *ie.IE) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionModificationRequestFull(seq, upSEID, message.SessionModificationRequestParams{
		UpdateQERs: []*ie.IE{updateQER},
	})
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Session Modification Request (update QER): %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request (update QER): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response (update QER): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("pfcpclient: update-QER Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return nil
}

// UpdateURR sends a PFCP Session Modification Request carrying a single
// Update URR (Stage C Phase 10b — Gy CCA-U quota renewal re-provisioning
// an existing URR's Volume Quota after a Session Report), per TS 29.244
// Rel-15 §7.5.4/§7.5.5, Table 7.5.4.4. Mirrors UpdateQER's shape exactly.
func (c *Client) UpdateURR(ctx context.Context, upSEID uint64, updateURR *ie.IE) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionModificationRequestFull(seq, upSEID, message.SessionModificationRequestParams{
		UpdateURRs: []*ie.IE{updateURR},
	})
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Session Modification Request (update URR): %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request (update URR): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response (update URR): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("pfcpclient: update-URR Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return nil
}

// AddBearerRules sends a PFCP Session Modification Request carrying
// Create PDR/FAR/QER (Stage B Phase 8 — dedicated bearer add), per TS
// 29.244 Rel-15 §7.5.4/§7.5.5 Table 7.5.4.1-1. Mirrors
// vectorcore-sgw's own pfcpclient.AddBearerRulesOnPeer naming/shape (see
// docs/compliance/phase8-dedicated-bearers-tft.md's C22 pass). Returns the
// UPF's Created PDR IEs so the caller can extract the newly allocated
// uplink F-TEID, same pattern as EstablishSession's CreatedPDRs.
func (c *Client) AddBearerRules(ctx context.Context, upSEID uint64, createPDRs, createFARs, createQERs []*ie.IE) ([]*ie.IE, error) {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionModificationRequestFull(seq, upSEID, message.SessionModificationRequestParams{
		CreatePDRs: createPDRs, CreateFARs: createFARs, CreateQERs: createQERs,
	})
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: marshal Session Modification Request (add bearer): %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: send Session Modification Request (add bearer): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: parse Session Modification Response (add bearer): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return nil, fmt.Errorf("pfcpclient: add-bearer Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return resp.CreatedPDRs, nil
}

// ModifySessionFull sends one PFCP Session Modification Request carrying
// any mix of Create/Update/Remove IEs (TS 29.244 Rel-15 §7.5.4, Table
// 7.5.4.1-1), applied by the UPF atomically (audit H-3), and returns the
// Created PDR and Created Traffic Endpoint IEs (told apart by type) —
// used where several changes must take effect together, e.g. an access
// handover's new uplink PDR plus downlink FAR switch (audit M-2).
func (c *Client) ModifySessionFull(ctx context.Context, upSEID uint64, params message.SessionModificationRequestParams) ([]*ie.IE, error) {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionModificationRequestFull(seq, upSEID, params)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: marshal Session Modification Request: %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: send Session Modification Request: %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: parse Session Modification Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return nil, fmt.Errorf("pfcpclient: Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return append(resp.CreatedPDRs, resp.CreatedTrafficEndpoints...), nil
}

// RemoveBearerRules sends a PFCP Session Modification Request carrying
// Remove PDR/FAR/QER (Stage B Phase 8 — dedicated bearer removal without
// tearing down the whole PFCP session), mirroring
// vectorcore-sgw's pfcpclient.RemoveBearerRulesOnPeer.
func (c *Client) RemoveBearerRules(ctx context.Context, upSEID uint64, removePDRs, removeFARs, removeQERs []*ie.IE) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionModificationRequestFull(seq, upSEID, message.SessionModificationRequestParams{
		RemovePDRs: removePDRs, RemoveFARs: removeFARs, RemoveQERs: removeQERs,
	})
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Session Modification Request (remove bearer): %w", err)
	}
	epoch := c.epoch.Load()
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request (remove bearer): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response (remove bearer): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	c.noteCause(cause, epoch)
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("pfcpclient: remove-bearer Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return nil
}
