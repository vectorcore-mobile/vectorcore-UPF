package enrichrunner

import (
	"context"
	"log/slog"

	"vectorcore-upf/internal/upf/enrichproxy"
)

// rxSocket is the receive side: redirected, still-GTP-U-encapsulated
// frames from ebpf/xdp_upf_gtpu.c's ACTION_ENRICH path
// (upf_enrich_xsks_map). Abstracted so Runner's frame-handling logic is
// testable without a real AF_XDP socket — see socket.go's AFXDPSocket for
// the real implementation and this package's doc comment for why the
// real thing cannot be exercised in this sandbox.
type rxSocket interface {
	ReadFrame() ([]byte, error)
}

// txSocket is the re-injection side: the rebuilt frame is written back
// onto the local end of a veth pair whose peer end has the SAME loaded
// XDP program attached, so it re-enters xdp_upf_gtpu_func as ordinary
// ingress traffic and gets identical FIB lookup, DSCP marking, and
// per-rule packet/byte counters to any other uplink flow — this
// component never reimplements that logic independently. See
// struct upf_config's enrich_loopback_ifindex field for the loop-
// avoidance mechanism that keeps this from re-triggering ACTION_ENRICH.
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

// Runner is the AF_XDP socket-owning runtime component. See this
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
	rx    rxSocket
	tx    txSocket
	fars  FARLookup
	flows *flowTable
	log   *slog.Logger
}

// New constructs a Runner. rx/tx/fars are required (non-nil).
func New(rx rxSocket, tx txSocket, fars FARLookup, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	return &Runner{rx: rx, tx: tx, fars: fars, flows: newFlowTable(), log: log}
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
		r.handleFrame(raw)
	}
}

func (r *Runner) handleFrame(raw []byte) {
	f, ok := ParseFrame(raw)
	if !ok {
		r.forward(raw)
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
		r.forward(raw)
	}
}

func (r *Runner) handleUplink(f *Frame, key FlowKey, raw []byte) {
	if delta := r.flows.uplinkDelta(key); delta != 0 {
		// A continuation segment on a flow with a pending insertion
		// earlier in the stream (see flow.go's doc comment for why this
		// rewrite is required for the connection to stay valid).
		f.AdjustSeq(delta)
		r.forward(f.raw)
		return
	}

	headerName, headerValue, ok := r.fars.HeaderEnrichmentForTEID(f.TEID())
	if !ok {
		r.forward(raw)
		return
	}

	enriched, err := enrichproxy.Enrich(f.Payload(), headerName, headerValue)
	if err != nil {
		// Not a complete single-segment HTTP request (or malformed) —
		// this is an expected, named scope limit (see Runner's doc
		// comment), not an error condition warranting a dropped packet.
		r.log.Debug("enrichrunner: frame not enrichable, forwarding unmodified", "teid", f.TEID(), "reason", err)
		r.forward(raw)
		return
	}
	if delta := len(enriched) - len(f.Payload()); delta != 0 {
		r.flows.set(key, int32(delta))
	}
	rebuilt, err := f.Rebuild(enriched)
	if err != nil {
		r.log.Warn("enrichrunner: failed to rebuild enriched frame, forwarding unmodified", "teid", f.TEID(), "error", err)
		r.forward(raw)
		return
	}
	r.forward(rebuilt)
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
		r.forward(raw)
		return
	}
	f.AdjustAck(-delta)
	r.forward(f.raw)
}

func (r *Runner) forward(raw []byte) {
	if err := r.tx.WriteFrame(raw); err != nil {
		r.log.Warn("enrichrunner: write to loopback re-injection socket failed", "error", err)
	}
}
