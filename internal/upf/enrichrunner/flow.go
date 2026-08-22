package enrichrunner

import (
	"net/netip"
	"sync"
)

// FlowKey identifies one direction of a TCP 4-tuple.
type FlowKey struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
}

// reverse returns the key for the opposite direction of the same
// connection (swap src/dst) — used to look up the delta for a downlink
// ACK against the uplink flow that produced it.
func (k FlowKey) reverse() FlowKey {
	return FlowKey{Src: k.Dst, Dst: k.Src, SrcPort: k.DstPort, DstPort: k.SrcPort}
}

// flowTable tracks, per TCP connection, the cumulative byte delta an
// enrichment insertion introduced into the uplink byte stream.
//
// Why this is needed at all: inserting N extra bytes into one uplink
// segment's HTTP request changes that connection's byte-stream numbering
// from the enrichment point onward. TCP sequence numbers describe a
// byte-stream position, not a per-segment count, so every uplink segment
// on the same connection *after* the insertion point must have its
// sequence number increased by N (the origin server has already counted
// those N extra bytes as received), and every downlink segment
// acknowledging uplink bytes past that point must have its
// acknowledgment number decreased by N (the origin's ACK reflects a
// stream position N bytes further along than the UE's own view of what
// it sent) — otherwise the origin sees an apparent N-byte gap and the UE
// sees acknowledgments for bytes it never sent, and the connection
// breaks. This is the standard, well-understood technique for in-path
// content-length-changing modification without full proxy termination
// (RFC 9293 §3.4's sequence-number space is exactly what's being
// translated here) — the same class of problem a NAT ALG solves when
// rewriting embedded addresses changes a payload's length.
//
// Explicit scope limits, not silently omitted: this table assumes
// in-order segment arrival (no reordering/retransmission handling) and is
// evicted on FIN/RST, not on a full TCP state machine — see runner.go's
// doc comment for the DEFERRED items this implies.
type flowTable struct {
	mu    sync.Mutex
	delta map[FlowKey]int32
}

func newFlowTable() *flowTable {
	return &flowTable{delta: make(map[FlowKey]int32)}
}

// set records delta for key (the uplink flow an enrichment insertion just
// occurred on).
func (t *flowTable) set(key FlowKey, delta int32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.delta[key] = delta
}

// uplinkDelta returns the recorded delta for an uplink flow, or 0 if none
// is pending.
func (t *flowTable) uplinkDelta(key FlowKey) int32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.delta[key]
}

// downlinkDelta returns the delta pending for the uplink flow that key
// (a downlink flow) is acknowledging, or 0 if none.
func (t *flowTable) downlinkDelta(key FlowKey) int32 {
	return t.uplinkDelta(key.reverse())
}

// evict removes a flow's tracked delta (called on FIN/RST — see
// runner.go).
func (t *flowTable) evict(key FlowKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.delta, key)
	delete(t.delta, key.reverse())
}
