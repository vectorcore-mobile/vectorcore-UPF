// Package transport provides GTPv2-C UDP transport: outbound requests with
// T3-RESPONSE/N3-REQUESTS retransmission, an inbound Serve loop with
// retransmit detection, per TS 29.274 Rel-15 §7.6 ("Reliable Delivery of
// Signalling Messages"). T3/N3 values themselves are implementation
// defined per §7.6 ("T3-RESPONSE timer and N3-REQUESTS counter setting is
// implementation dependent") — there is no spec-fixed numeric default to
// extract; they are caller-supplied config, matching vectorcore-sgw's own
// config-driven t3Seconds/n3.
package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/panicguard"
)

// inboundCacheTTL is how long a server-side response is held for
// retransmit detection per TS 29.274 Rel-15 §7.6 ("Duplicated reply
// messages shall be discarded by the receiver"). Sized to outlast a
// typical peer T3*N3 window with margin, matching vectorcore-sgw's
// internal/gtpv2/transport TTL.
const inboundCacheTTL = 30 * time.Second

// Handler is called when an inbound GTPv2-C request arrives. The
// implementation must send any response via conn (Reply) before
// returning.
type Handler func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte)

// retransmitKey identifies an inbound request for retransmission handling
// per TS 29.274 Rel-15 §7.6: "an Initial message and its Triggered
// message ... shall have exactly the same Sequence Number value."
type retransmitKey struct {
	addr    string // "ip:port"
	seq     uint32
	msgType uint8
}

type cachedResponse struct {
	raw     []byte
	expires time.Time
}

// transactionKey identifies an outbound pending transaction by peer
// address, sequence number, and expected response type.
type transactionKey struct {
	addr         string
	seq          uint32
	responseType uint8
}

// Conn is a GTPv2-C UDP endpoint with transaction management.
type Conn struct {
	conn   *net.UDPConn
	log    *slog.Logger
	t3     time.Duration
	n3     int
	seqMu  sync.Mutex
	seqVal uint32 // 24-bit sequence counter (MSB reserved for Command messages per §7.6; unused this phase)

	pendingMu sync.Mutex
	pending   map[transactionKey]*pendingRequest

	inboundCacheMu sync.Mutex
	inboundCache   map[retransmitKey]cachedResponse
	inFlight       map[retransmitKey]struct{}

	handler atomic.Pointer[Handler]

	// dispatchSem bounds concurrent inbound-packet goroutines so a burst
	// of packets cannot exhaust memory/goroutines; excess packets are
	// dropped rather than queued unboundedly (malformed/flood-safety, not
	// a spec requirement).
	dispatchSem chan struct{}
}

type pendingRequest struct {
	addr   *net.UDPAddr
	result chan pendingResult
	cancel context.CancelFunc
}

type pendingResult struct {
	raw []byte
	err error
}

// Listen creates a GTPv2-C UDP listener on the given address.
func Listen(addr string, t3Seconds, n3 int, log *slog.Logger) (*Conn, error) {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", addr, err)
	}
	uc, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return nil, fmt.Errorf("listen UDP %s: %w", addr, err)
	}
	return &Conn{
		conn:         uc,
		log:          log,
		t3:           time.Duration(t3Seconds) * time.Second,
		n3:           n3,
		pending:      make(map[transactionKey]*pendingRequest),
		inboundCache: make(map[retransmitKey]cachedResponse),
		inFlight:     make(map[retransmitKey]struct{}),
		dispatchSem:  make(chan struct{}, 4096),
	}, nil
}

// SetHandler registers the inbound request handler.
func (c *Conn) SetHandler(h Handler) {
	c.handler.Store(&h)
}

// LocalAddr returns the local UDP address.
func (c *Conn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// SetDSCP applies IPv4 DSCP marking to packets sent by this GTPv2-C
// socket.
func (c *Conn) SetDSCP(dscp uint8) error {
	return setUDPConnIPv4DSCP(c.conn, dscp)
}

// Serve reads incoming packets and dispatches them until ctx is
// cancelled. Per rule C9, this must be started before any Send() call can
// receive a response — Send blocks on the pending-transaction map, which
// only the read loop started here ever delivers into.
func (c *Conn) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = c.conn.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, addr, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("GTPv2-C read: %w", err)
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case c.dispatchSem <- struct{}{}:
			go func() {
				defer func() { <-c.dispatchSem }()
				// Audit M-9: one bad packet must not take the SMF down.
				defer panicguard.Recover(c.log, "GTPv2-C packet", "from", addr)
				c.dispatch(addr, pkt)
			}()
		default:
			c.log.Warn("GTPv2-C dispatch overload — packet dropped", "from", addr)
		}
	}
}

func (c *Conn) dispatch(addr *net.UDPAddr, raw []byte) {
	h, body, err := message.ParseHeader(raw)
	if err != nil {
		var vnErr *message.ErrVersionNotSupported
		if errors.As(err, &vnErr) {
			// Per TS 29.274 Rel-15 §7.7.2: unsupported version -> Version
			// Not Supported Indication. This phase does not implement
			// VNSI marshaling (out of scope: no session/EPC-specific
			// message set yet to be "unsupported" against beyond Echo),
			// so unsupported-version packets are logged and dropped
			// rather than answered — safe malformed-input handling
			// without overclaiming a message type this phase doesn't
			// build.
			c.log.Warn("GTPv2-C: unsupported version — dropped", "from", addr, "version", vnErr.Version)
			return
		}
		var lenErr *message.ErrInvalidLength
		if errors.As(err, &lenErr) {
			c.replyInvalidLength(addr, lenErr.Hdr)
			return
		}
		c.log.Warn("GTPv2-C: invalid header — dropped", "from", addr, "error", err)
		return
	}
	if err := message.ValidateTFlag(h); err != nil {
		c.log.Warn("GTPv2-C T-flag violation — discarding", "from", addr, "msg_type", h.MessageType, "error", err)
		return
	}

	if isResponseType(h.MessageType) {
		if c.deliverResponse(addr, h.MessageType, h.SequenceNumber, raw) {
			return
		}
		// Per §7.7.1: "A received reply message without a matching
		// outstanding message that is waiting for a reply should be
		// discarded."
		c.log.Debug("GTPv2-C: response with no matching pending request — discarded", "from", addr, "msg_type", h.MessageType, "seq", h.SequenceNumber)
		return
	}

	c.processRequest(addr, h, body, raw)
}

// replyInvalidLength applies TS 29.274 §7.7.3 to a message whose GTP
// Length field runs past the UDP payload (audit M-5): "Apart from a
// piggybacked GTP message or an Echo Request message, if a GTP entity
// receives a Request message within an IP/UDP packet of a length that is
// inconsistent with the value specified in the Length field of the GTP
// header, then the receiving GTP entity should log the error and shall
// send the Response message with Cause IE value set to "Invalid Length"";
// a Response "shall silently discard the message". The body cannot be
// trusted, so the response carries TEID 0 — §5.5.2's implementation option
// ("the node may not look up the remote peer's TEID and set the GTPv2-C
// header TEID to zero in the response message") — and only the Cause.
// Unknown message types are silently discarded (§7.7.4).
func (c *Conn) replyInvalidLength(addr *net.UDPAddr, h message.Header) {
	respType, known := message.ResponseTypeFor(h.MessageType)
	if !known || h.PiggyBacked || h.MessageType == message.MsgTypeEchoRequest || isResponseType(h.MessageType) {
		c.log.Warn("GTPv2-C: invalid length — silently discarded (§7.7.3)", "from", addr, "msg_type", h.MessageType)
		return
	}
	c.log.Warn("GTPv2-C: invalid length — answered with Cause \"Invalid length\" (§7.7.3)", "from", addr, "msg_type", h.MessageType, "seq", h.SequenceNumber)
	resp, err := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: respType, SequenceNumber: h.SequenceNumber},
		[]*ie.IE{ie.NewCause(ie.CauseInvalidLength, 0, 0, 0, nil)})
	if err != nil {
		c.log.Error("GTPv2-C: failed to marshal Invalid Length response", "error", err)
		return
	}
	if err := c.Reply(addr, resp); err != nil {
		c.log.Warn("GTPv2-C: failed to send Invalid Length response", "to", addr, "error", err)
	}
}

func (c *Conn) processRequest(addr *net.UDPAddr, h message.Header, body []byte, raw []byte) {
	// Per TS 29.274 Rel-15 §7.6.3-equivalent retransmit handling (rule
	// C7): atomically check whether this (peer, seq, type) is cached
	// (retransmit after response), in-flight (concurrent duplicate), or
	// new.
	key := retransmitKey{addr: addr.String(), seq: h.SequenceNumber, msgType: h.MessageType}
	cached, inFlight := c.checkAndMarkInFlight(key)
	if cached != nil {
		c.log.Debug("GTPv2-C retransmit — resending cached response", "from", addr, "seq", h.SequenceNumber, "msg_type", h.MessageType)
		if _, err := c.conn.WriteToUDP(cached, addr); err != nil {
			c.log.Warn("GTPv2-C retransmit cache send failed", "to", addr, "error", err)
		}
		return
	}
	if inFlight {
		c.log.Debug("GTPv2-C concurrent duplicate dropped — handler in progress", "from", addr, "seq", h.SequenceNumber, "msg_type", h.MessageType)
		return
	}
	defer c.clearInFlight(key)

	hp := c.handler.Load()
	if hp == nil {
		c.log.Warn("GTPv2-C no handler registered", "from", addr, "msg_type", h.MessageType)
		return
	}
	_ = body
	(*hp)(c, addr, h, raw)
}

// isResponseType reports whether msgType is a response message, generically
// via message.RequestTypeFor (added Stage A Phase 2) rather than Phase 1's
// Echo-only hardcoded check — this now also covers Create/Modify/Delete
// Session Response.
func isResponseType(msgType uint8) bool {
	_, ok := message.RequestTypeFor(msgType)
	return ok
}

func (c *Conn) deliverResponse(addr *net.UDPAddr, msgType uint8, seq uint32, raw []byte) bool {
	key := transactionKey{addr: addr.String(), seq: seq, responseType: msgType}
	c.pendingMu.Lock()
	pr, ok := c.pending[key]
	if ok {
		delete(c.pending, key)
	}
	c.pendingMu.Unlock()
	if !ok {
		return false
	}
	pr.result <- pendingResult{raw: raw}
	pr.cancel()
	return true
}

func (c *Conn) checkAndMarkInFlight(key retransmitKey) (cached []byte, inFlight bool) {
	c.inboundCacheMu.Lock()
	defer c.inboundCacheMu.Unlock()
	if entry, ok := c.inboundCache[key]; ok {
		if !time.Now().After(entry.expires) {
			return entry.raw, false
		}
		delete(c.inboundCache, key)
	}
	if _, ok := c.inFlight[key]; ok {
		return nil, true
	}
	c.inFlight[key] = struct{}{}
	return nil, false
}

func (c *Conn) clearInFlight(key retransmitKey) {
	c.inboundCacheMu.Lock()
	delete(c.inFlight, key)
	c.inboundCacheMu.Unlock()
}

func (c *Conn) storeInboundCache(key retransmitKey, resp []byte) {
	c.inboundCacheMu.Lock()
	defer c.inboundCacheMu.Unlock()
	now := time.Now()
	for k, v := range c.inboundCache {
		if now.After(v.expires) {
			delete(c.inboundCache, k)
		}
	}
	dst := make([]byte, len(resp))
	copy(dst, resp)
	c.inboundCache[key] = cachedResponse{raw: dst, expires: now.Add(inboundCacheTTL)}
}

// Send transmits a request to addr and waits for the response, retrying
// per T3-RESPONSE/N3-REQUESTS (TS 29.274 Rel-15 §7.6).
func (c *Conn) Send(ctx context.Context, addr *net.UDPAddr, raw []byte) ([]byte, error) {
	reqHdr, _, err := message.ParseHeader(raw)
	if err != nil {
		return nil, err
	}
	respType, ok := message.ResponseTypeFor(reqHdr.MessageType)
	if !ok {
		return nil, fmt.Errorf("GTPv2-C: no response type for request msg_type=%d", reqHdr.MessageType)
	}

	result := make(chan pendingResult, 1)
	tCtx, cancel := context.WithCancel(ctx)
	key := transactionKey{addr: addr.String(), seq: reqHdr.SequenceNumber, responseType: respType}

	c.pendingMu.Lock()
	if _, exists := c.pending[key]; exists {
		c.pendingMu.Unlock()
		cancel()
		return nil, fmt.Errorf("GTPv2-C: duplicate pending transaction addr=%s seq=%d response_type=%d", key.addr, key.seq, key.responseType)
	}
	c.pending[key] = &pendingRequest{addr: addr, result: result, cancel: cancel}
	c.pendingMu.Unlock()

	defer func() {
		cancel()
		c.pendingMu.Lock()
		delete(c.pending, key)
		c.pendingMu.Unlock()
	}()

	for attempt := 0; attempt < c.n3; attempt++ {
		if _, err := c.conn.WriteToUDP(raw, addr); err != nil {
			return nil, fmt.Errorf("GTPv2-C send: %w", err)
		}
		if raw, done, err := awaitResponse(ctx, tCtx, result, c.t3, reqHdr.SequenceNumber); done {
			return raw, err
		}
	}
	return nil, fmt.Errorf("GTPv2-C: no response after %d attempts (seq=%d)", c.n3, reqHdr.SequenceNumber)
}

// Reply sends a response to addr and caches it for inbound retransmit
// detection per TS 29.274 Rel-15 §7.6.
func (c *Conn) Reply(addr *net.UDPAddr, raw []byte) error {
	if _, err := c.conn.WriteToUDP(raw, addr); err != nil {
		return err
	}
	// The response's own sequence number equals the request's per §5.1
	// ("shall have exactly the same Sequence Number value"), so the cache
	// key can be built directly from the response header and its request
	// type via message.RequestTypeFor (generalized Stage A Phase 2 from
	// Phase 1's Echo-only hardcoded pairing).
	if h, _, err := message.ParseHeader(raw); err == nil {
		if reqType, ok := message.RequestTypeFor(h.MessageType); ok {
			key := retransmitKey{addr: addr.String(), seq: h.SequenceNumber, msgType: reqType}
			c.storeInboundCache(key, raw)
		}
	}
	return nil
}

// AllocSeq allocates the next 24-bit sequence number. Per TS 29.274
// Rel-15 §7.6, the most significant bit is reserved to mark Command
// messages (not used by this phase's Echo-only message set), so plain
// sequential allocation with 24-bit wraparound is sufficient here.
func (c *Conn) AllocSeq() uint32 {
	c.seqMu.Lock()
	defer c.seqMu.Unlock()
	c.seqVal = (c.seqVal + 1) & 0xFFFFFF
	return c.seqVal
}

// Close shuts down the connection.
func (c *Conn) Close() error {
	return c.conn.Close()
}

// awaitResponse waits one retransmission interval for the response to
// request seq. done=false means the interval passed: retransmit.
// deliverResponse posts the response and then cancels tCtx, so both can
// be ready at once; the response wins. Before (found during audit M-9),
// Send could return (nil, nil) for an answered request.
func awaitResponse(ctx, tCtx context.Context, result <-chan pendingResult, interval time.Duration, seq uint32) (raw []byte, done bool, err error) {
	select {
	case res := <-result:
		return res.raw, true, res.err
	case <-tCtx.Done():
		select {
		case res := <-result:
			return res.raw, true, res.err
		default:
		}
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		return nil, true, fmt.Errorf("GTPv2-C: transaction seq=%d cancelled", seq)
	case <-time.After(interval):
		return nil, false, nil
	}
}
