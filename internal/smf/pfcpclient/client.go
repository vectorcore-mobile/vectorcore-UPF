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

	reportHandler ReportHandler // nil until SetReportHandler is called (Stage C Phase 10)
}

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
	c.reportHandler = h
}

func (c *Client) handleInbound(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	if hdr.MessageType != message.MsgTypeSessionReportRequest {
		c.log.Warn("pfcpclient: unexpected inbound PFCP message type", "from", addr, "msg_type", hdr.MessageType)
		return
	}
	req, err := message.ParseSessionReportRequest(raw)
	if err != nil {
		c.log.Warn("pfcpclient: failed to parse Session Report Request", "from", addr, "error", err)
		return
	}
	if c.reportHandler != nil {
		c.reportHandler(req.SEID, req.UsageReports)
	}
	resp, err := message.MarshalSessionReportResponse(req.SequenceNumber, req.SEID, ie.CauseRequestAccepted)
	if err != nil {
		c.log.Error("pfcpclient: failed to marshal Session Report Response", "error", err)
		return
	}
	if err := conn.Reply(addr, resp); err != nil {
		c.log.Warn("pfcpclient: failed to send Session Report Response", "to", addr, "error", err)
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
	c.associated.Store(true)
	c.log.Info("PFCP: association established", "upf", c.upfAddr)
	return nil
}

// Heartbeat sends a PFCP Heartbeat Request to the UPF per TS 29.244
// Rel-15 §7.4.2.1/§7.4.2.2.
func (c *Client) Heartbeat(ctx context.Context) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalHeartbeatRequest(seq, c.startTime)
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Heartbeat Request: %w", err)
	}
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		c.associated.Store(false)
		return fmt.Errorf("pfcpclient: send Heartbeat Request: %w", err)
	}
	if _, err := message.ParseHeartbeatResponse(respRaw); err != nil {
		return fmt.Errorf("pfcpclient: parse Heartbeat Response: %w", err)
	}
	return nil
}

// RunHeartbeat runs periodic Heartbeat on interval until ctx is
// cancelled, re-associating automatically if a Heartbeat fails (the UPF
// may have restarted — a fresh Association Setup is the spec-correct
// recovery path, not a bare retry of the same Heartbeat).
func (c *Client) RunHeartbeat(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.Heartbeat(ctx); err != nil {
				c.log.Warn("PFCP: heartbeat failed, re-associating", "upf", c.upfAddr, "error", err)
				if assocErr := c.Associate(ctx); assocErr != nil {
					c.log.Warn("PFCP: re-association failed", "upf", c.upfAddr, "error", assocErr)
				}
			}
		}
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
}

func (c *Client) EstablishSession(ctx context.Context, cpSEID uint64, createPDRs, createFARs, createQERs, createURRs []*ie.IE) (*EstablishResult, error) {
	if !c.associated.Load() {
		return nil, fmt.Errorf("pfcpclient: no established PFCP association with %s", c.upfAddr)
	}
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionEstablishmentRequest(seq, ie.NewNodeIDIPv4(c.localIP), ie.NewFSEID(cpSEID, c.localIP), createPDRs, createFARs, createQERs, createURRs)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: marshal Session Establishment Request: %w", err)
	}
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: send Session Establishment Request: %w", err)
	}
	resp, err := message.ParseSessionEstablishmentResponse(respRaw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: parse Session Establishment Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		return nil, fmt.Errorf("pfcpclient: Session Establishment rejected by %s: cause=%d", c.upfAddr, cause)
	}
	// C11 (applied to PFCP): UP F-SEID validated present on success by
	// ParseSessionEstablishmentResponse already.
	upFSEID, err := resp.UPFSEID.FSEIDValue()
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: decode UP F-SEID: %w", err)
	}
	return &EstablishResult{UPSEID: upFSEID.SEID, CreatedPDRs: resp.CreatedPDRs}, nil
}

// DeleteSession sends a PFCP Session Deletion Request per TS 29.244
// Rel-15 §7.5.6/§7.5.7. upSEID is the UPF's SEID from EstablishSession's
// result, used as the header SEID per §7.2.2.4.1.
func (c *Client) DeleteSession(ctx context.Context, upSEID uint64) error {
	seq := c.conn.AllocSeq()
	raw, err := message.MarshalSessionDeletionRequest(seq, upSEID)
	if err != nil {
		return fmt.Errorf("pfcpclient: marshal Session Deletion Request: %w", err)
	}
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Deletion Request: %w", err)
	}
	resp, err := message.ParseSessionDeletionResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Deletion Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("pfcpclient: Session Deletion rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return nil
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
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request: %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response: %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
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
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request (update QER): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response (update QER): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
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
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request (update URR): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response (update URR): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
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
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: send Session Modification Request (add bearer): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return nil, fmt.Errorf("pfcpclient: parse Session Modification Response (add bearer): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		return nil, fmt.Errorf("pfcpclient: add-bearer Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return resp.CreatedPDRs, nil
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
	respRaw, err := c.conn.Send(ctx, c.upfAddr, raw)
	if err != nil {
		return fmt.Errorf("pfcpclient: send Session Modification Request (remove bearer): %w", err)
	}
	resp, err := message.ParseSessionModificationResponse(respRaw)
	if err != nil {
		return fmt.Errorf("pfcpclient: parse Session Modification Response (remove bearer): %w", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		return fmt.Errorf("pfcpclient: remove-bearer Session Modification rejected by %s: cause=%d", c.upfAddr, cause)
	}
	return nil
}
