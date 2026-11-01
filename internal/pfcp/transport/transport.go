// Package transport provides PFCP UDP transport: outbound requests with
// T1/N1 retransmission, an inbound Serve loop with retransmit detection,
// per TS 29.244 Rel-15 §7.6 ("Reliable Delivery of PFCP Messages"). T1/N1
// values are implementation-defined per §7.6, the same as GTPv2-C's
// T3/N3 (internal/gtpv2/transport) — caller-supplied config, no
// spec-fixed numeric default to extract.
//
// Structurally mirrors internal/gtpv2/transport (same Conn shape, Serve
// loop, retransmit cache, Send/Reply/AllocSeq/Close), with one
// PFCP-specific difference: the retransmit/transaction key is (peer addr,
// sequence number) only — PFCP's sequence number is unique per message
// exchange regardless of message type (unlike GTPv2-C, which pairs a
// response type with its request type in the key because Echo and session
// messages can share a sequence space). Confirmed against
// vectorcore-sgw/internal/pfcp/transport/transport.go, which uses the same
// (addr, seq)-only key.
package transport

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/pfcp/message"
)

// inboundCacheTTL is how long a server-side response is held for
// retransmit detection per TS 29.244 Rel-15 §7.6.
const inboundCacheTTL = 30 * time.Second

// Handler is called when an inbound PFCP request arrives. The
// implementation must send any response via conn (Reply) before
// returning.
type Handler func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte)

type retransmitKey struct {
	addr string
	seq  uint32
}

type cachedResponse struct {
	raw     []byte
	expires time.Time
}

type transactionKey struct {
	addr string
	seq  uint32
}

// Conn is a PFCP UDP endpoint with transaction management.
type Conn struct {
	conn   *net.UDPConn
	log    *slog.Logger
	t1     time.Duration
	n1     int
	seqMu  sync.Mutex
	seqVal uint32 // 24-bit sequence counter

	pendingMu sync.Mutex
	pending   map[transactionKey]*pendingRequest

	inboundCacheMu sync.Mutex
	inboundCache   map[retransmitKey]cachedResponse
	inFlight       map[retransmitKey]struct{}

	handler atomic.Pointer[Handler]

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

// Listen creates a PFCP UDP listener on the given address.
func Listen(addr string, t1Seconds, n1 int, log *slog.Logger) (*Conn, error) {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("PFCP resolve %q: %w", addr, err)
	}
	uc, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return nil, fmt.Errorf("PFCP listen %s: %w", addr, err)
	}
	return &Conn{
		conn:         uc,
		log:          log,
		t1:           time.Duration(t1Seconds) * time.Second,
		n1:           n1,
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

// Serve reads incoming packets and dispatches them until ctx is
// cancelled. Per rule C9, this must be started before any Send() call can
// receive a response.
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
			return fmt.Errorf("PFCP read: %w", err)
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case c.dispatchSem <- struct{}{}:
			go func() {
				defer func() { <-c.dispatchSem }()
				// Audit M-9: one bad packet must not take the SMF or UPF down.
				defer panicguard.Recover(c.log, "PFCP packet", "from", addr)
				c.dispatch(addr, pkt)
			}()
		default:
			c.log.Warn("PFCP dispatch overload — packet dropped", "from", addr)
		}
	}
}

func (c *Conn) dispatch(addr *net.UDPAddr, raw []byte) {
	h, _, err := message.ParseHeader(raw)
	if err != nil {
		c.log.Warn("PFCP invalid header — dropped", "from", addr, "error", err)
		return
	}

	if isResponseType(h.MessageType) {
		if c.deliverResponse(addr, h.SequenceNumber, raw) {
			return
		}
		c.log.Debug("PFCP: response with no matching pending request — discarded", "from", addr, "msg_type", h.MessageType, "seq", h.SequenceNumber)
		return
	}

	c.processRequest(addr, h, raw)
}

func (c *Conn) processRequest(addr *net.UDPAddr, h message.Header, raw []byte) {
	// Rule C7 (applied to PFCP): retransmit detection per TS 29.244 §7.6.
	key := retransmitKey{addr: addr.String(), seq: h.SequenceNumber}
	cached, inFlight := c.checkAndMarkInFlight(key)
	if cached != nil {
		c.log.Debug("PFCP retransmit — resending cached response", "from", addr, "seq", h.SequenceNumber, "msg_type", h.MessageType)
		if _, err := c.conn.WriteToUDP(cached, addr); err != nil {
			c.log.Warn("PFCP retransmit cache send failed", "to", addr, "error", err)
		}
		return
	}
	if inFlight {
		c.log.Debug("PFCP concurrent duplicate dropped — handler in progress", "from", addr, "seq", h.SequenceNumber, "msg_type", h.MessageType)
		return
	}
	defer c.clearInFlight(key)

	hp := c.handler.Load()
	if hp == nil {
		c.log.Warn("PFCP no handler registered", "from", addr, "msg_type", h.MessageType)
		return
	}
	(*hp)(c, addr, h, raw)
}

func isResponseType(msgType uint8) bool {
	_, ok := message.RequestTypeFor(msgType)
	return ok
}

func (c *Conn) deliverResponse(addr *net.UDPAddr, seq uint32, raw []byte) bool {
	key := transactionKey{addr: addr.String(), seq: seq}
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
// per T1/N1 (TS 29.244 Rel-15 §7.6).
func (c *Conn) Send(ctx context.Context, addr *net.UDPAddr, raw []byte) ([]byte, error) {
	reqHdr, _, err := message.ParseHeader(raw)
	if err != nil {
		return nil, err
	}

	result := make(chan pendingResult, 1)
	tCtx, cancel := context.WithCancel(ctx)
	key := transactionKey{addr: addr.String(), seq: reqHdr.SequenceNumber}

	c.pendingMu.Lock()
	if _, exists := c.pending[key]; exists {
		c.pendingMu.Unlock()
		cancel()
		return nil, fmt.Errorf("PFCP: duplicate pending transaction addr=%s seq=%d", key.addr, key.seq)
	}
	c.pending[key] = &pendingRequest{addr: addr, result: result, cancel: cancel}
	c.pendingMu.Unlock()

	defer func() {
		cancel()
		c.pendingMu.Lock()
		delete(c.pending, key)
		c.pendingMu.Unlock()
	}()

	for attempt := 0; attempt < c.n1; attempt++ {
		if _, err := c.conn.WriteToUDP(raw, addr); err != nil {
			return nil, fmt.Errorf("PFCP send: %w", err)
		}
		if raw, done, err := awaitResponse(ctx, tCtx, result, c.t1, reqHdr.SequenceNumber); done {
			return raw, err
		}
	}
	return nil, fmt.Errorf("PFCP: no response after %d attempts (seq=%d)", c.n1, reqHdr.SequenceNumber)
}

// Reply sends a response to addr and caches it for inbound retransmit
// detection per TS 29.244 Rel-15 §7.6.
func (c *Conn) Reply(addr *net.UDPAddr, raw []byte) error {
	if _, err := c.conn.WriteToUDP(raw, addr); err != nil {
		return err
	}
	if h, _, err := message.ParseHeader(raw); err == nil {
		key := retransmitKey{addr: addr.String(), seq: h.SequenceNumber}
		c.storeInboundCache(key, raw)
	}
	return nil
}

// AllocSeq allocates the next 24-bit sequence number.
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
		return nil, true, fmt.Errorf("PFCP: transaction seq=%d cancelled", seq)
	case <-time.After(interval):
		return nil, false, nil
	}
}
