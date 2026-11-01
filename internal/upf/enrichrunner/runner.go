package enrichrunner

import (
	"context"
	"log/slog"

	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/upf/enrichproxy"
)

// rxSocket is the receive side: frames ACTION_ENRICH diverted into
// ebpf/xdp_upf_gtpu.c's upf_enrich_ul_rb/upf_enrich_dl_rb ring buffers.
// Runner reads both directions through one rxSocket — see New's doc
// comment for how the two ringbufs are combined into it. Abstracted so
// Runner's frame-handling logic is testable without a real ring buffer —
// see socket.go's RingbufSocket for the real implementation and this
// package's doc comment for why the real thing cannot be exercised in
// this sandbox.
type rxSocket interface {
	ReadFrame() ([]byte, error)
}

// txSocket is the re-injection side: the rebuilt frame is handed back to
// the kernel via BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES) so it gets the
// exact same FIB lookup, DSCP marking, and per-rule packet/byte counters
// as any other flow — this component never reimplements that logic
// independently. See socket.go's LiveFrameTXSocket for the real
// implementation. Runner holds two instances (txUplink/txDownlink, New's
// parameters) since the two directions re-inject through different BPF
// programs — see LiveFrameTXSocket's doc comment.
type txSocket interface {
	WriteFrame([]byte) error
}

// FARLookup is the seam between this component and the UPF's PFCP session
// state (internal/upf/pfcpserver.Server) — it must never invent or cache
// enrichment content independently of what PFCP provisioned (rule C21:
// PFCP is authoritative, this component's behavior is a derived
// projection of it). Returns ok=false if teid has no associated FAR with
// Header Enrichment content (e.g. the rule was removed between the XDP
// redirect decision and this lookup, or the frame's TEID is stale).
type FARLookup interface {
	HeaderEnrichmentForTEID(teid uint32) (headerName, headerValue string, ok bool)
}

// Runner is the ring-buffer/live-frame-reinjection runtime component
// (header-enrichment transport redesign — see
// docs/compliance/header-enrichment-ringbuf-live-frames.md). See this
// package's doc comment for the overall architecture.
//
// Scope, stated explicitly rather than discovered later:
//   - Only a complete HTTP request contained in a single redirected frame
//     is enriched. A request whose headers span more than one TCP
//     segment (segmented/reassembly case) is passed through unmodified —
//     enrichproxy.Enrich's own CRLFCRLF-terminator check naturally
//     reports this as an error, which Runner treats as "not applicable,
//     forward as-is", never as a reason to drop the packet.
//   - Stage F Phase 14c closed the downlink gap Phase 14b deferred:
//     ebpf/xdp_upf_gtpu.c's handle_downlink now also redirects an
//     ACTION_ENRICH session's TCP/port-80 downlink traffic (the origin's
//     responses/ACKs) here, after that frame has already gone through the
//     exact same FIB/DSCP/counter treatment as any other downlink flow
//     (the redirect happens at the very end of handle_downlink, replacing
//     only the final bpf_redirect — see that function's own comment).
//     handleDownlink below looks up flowTable.downlinkDelta purely from
//     this component's own in-process state — it never re-consults
//     FARLookup/PFCP state for the downlink direction, since "is there a
//     pending insertion to acknowledge" is entirely a function of what
//     the uplink side already recorded for the same connection, not a
//     new policy decision.
type Runner struct {
	rx         rxSocket
	txUplink   txSocket
	txDownlink txSocket
	fars       FARLookup
	flows      *flowTable
	log        *slog.Logger
}

// New constructs a Runner. rx/txUplink/txDownlink/fars are required
// (non-nil). rx must multiplex both the uplink and downlink ring buffers
// into one ReadFrame() stream — see socket.go's DualRingbufSocket — since
// a single flowTable shared across both directions is what makes
// handleDownlink's ACK adjustment possible at all (it looks up state
// handleUplink recorded on the very same Runner); running two
// independent Runners, one per direction, would not share that state.
// handleFrame's own DestPort()==80/SrcPort()==80 check is what actually
// separates the two directions once a frame arrives here, not which
// physical ring buffer it came from.
func New(rx rxSocket, txUplink, txDownlink txSocket, fars FARLookup, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	return &Runner{rx: rx, txUplink: txUplink, txDownlink: txDownlink, fars: fars, flows: newFlowTable(), log: log}
}

// Run reads redirected frames until ctx is cancelled or rx.ReadFrame
// returns an error. Every frame this loop cannot confidently enrich is
// forwarded unmodified via tx — this component fails open, never drops a
// subscriber's packet because it didn't understand it (same "fail safe,
// never silently forward [wrongly]... never silently drop" philosophy
// this project's XDP program itself documents elsewhere).
func (r *Runner) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		raw, err := r.rx.ReadFrame()
		if err != nil {
			return err
		}
		r.handleFrameGuarded(raw)
	}
}

// handleFrameGuarded is handleFrame under panicguard (audit M-9): a frame
// that trips a bug is dropped, the runner keeps running.
func (r *Runner) handleFrameGuarded(raw []byte) {
	defer panicguard.Recover(r.log, "header enrichment frame")
	r.handleFrame(raw)
}

func (r *Runner) handleFrame(raw []byte) {
	f, ok := ParseFrame(raw)
	if !ok {
		// Cannot tell direction from an unparseable frame — default to
		// the uplink re-injection path (the more commonly hit direction,
		// and the one whose target program still applies real
		// decap/FIB/QER/DSCP handling rather than a raw XDP_TX).
		r.forwardUplink(raw)
		return
	}
	key := f.FlowKey()
	if f.Flags()&(tcpFlagFIN|tcpFlagRST) != 0 {
		defer r.flows.evict(key)
	}

	switch {
	case f.DestPort() == 80:
		r.handleUplink(f, key, raw)
	case f.SrcPort() == 80:
		r.handleDownlink(f, key, raw)
	default:
		// Redirected here by neither ACTION_ENRICH branch's own port-80
		// match (defensive only — should not occur in practice).
		r.forwardUplink(raw)
	}
}

func (r *Runner) handleUplink(f *Frame, key FlowKey, raw []byte) {
	if delta := r.flows.uplinkDelta(key); delta != 0 {
		// A continuation segment on a flow with a pending insertion
		// earlier in the stream (see flow.go's doc comment for why this
		// rewrite is required for the connection to stay valid).
		f.AdjustSeq(delta)
		r.forwardUplink(f.raw)
		return
	}

	headerName, headerValue, ok := r.fars.HeaderEnrichmentForTEID(f.TEID())
	if !ok {
		r.forwardUplink(raw)
		return
	}

	enriched, err := enrichproxy.Enrich(f.Payload(), headerName, headerValue)
	if err != nil {
		// Not a complete single-segment HTTP request (or malformed) —
		// this is an expected, named scope limit (see Runner's doc
		// comment), not an error condition warranting a dropped packet.
		r.log.Debug("enrichrunner: frame not enrichable, forwarding unmodified", "teid", f.TEID(), "reason", err)
		r.forwardUplink(raw)
		return
	}
	if delta := len(enriched) - len(f.Payload()); delta != 0 {
		r.flows.set(key, int32(delta))
	}
	rebuilt, err := f.Rebuild(enriched)
	if err != nil {
		r.log.Warn("enrichrunner: failed to rebuild enriched frame, forwarding unmodified", "teid", f.TEID(), "error", err)
		r.forwardUplink(raw)
		return
	}
	r.forwardUplink(rebuilt)
}

// handleDownlink (Stage F Phase 14c) is the origin's response/ACK side of
// an enrichment-affected connection. key is this frame's own (downlink)
// FlowKey; flowTable.downlinkDelta resolves it against the reverse
// (uplink) key the enrichment insertion was recorded under — see
// flow.go's doc comment for why the ACK number must be decreased by the
// same byte count the uplink side's sequence numbers were increased by.
func (r *Runner) handleDownlink(f *Frame, key FlowKey, raw []byte) {
	delta := r.flows.downlinkDelta(key)
	if delta == 0 {
		r.forwardDownlink(raw)
		return
	}
	f.AdjustAck(-delta)
	r.forwardDownlink(f.raw)
}

func (r *Runner) forwardUplink(raw []byte) {
	if err := r.txUplink.WriteFrame(raw); err != nil {
		r.log.Warn("enrichrunner: uplink live-frame re-injection failed", "error", err)
	}
}

func (r *Runner) forwardDownlink(raw []byte) {
	if err := r.txDownlink.WriteFrame(raw); err != nil {
		r.log.Warn("enrichrunner: downlink live-frame re-injection failed", "error", err)
	}
}
