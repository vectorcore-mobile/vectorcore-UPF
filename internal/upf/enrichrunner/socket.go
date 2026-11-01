//go:build linux

package enrichrunner

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// enrichMaxFrameLen matches ebpf/xdp_upf_gtpu.c's ENRICH_MAX_FRAME_LEN —
// the fixed capacity of struct enrich_frame's data array. Every ringbuf
// record is exactly 4+enrichMaxFrameLen bytes (the __u32 len field plus
// the full backing array, unconditionally, since bpf_ringbuf_reserve
// requires a compile-time-constant record size); only the first
// enrichLenFieldSize+len bytes of that record are real frame content.
const enrichMaxFrameLen = 2048
const enrichLenFieldSize = 4

// enrichReinjectSentinel matches ebpf/xdp_upf_gtpu.c's
// ENRICH_REINJECT_SENTINEL exactly — the reserved rx_queue_index value
// that tells ACTION_ENRICH not to re-divert a frame this package is
// itself handing back to the kernel. Kept as a named Go constant rather
// than re-deriving it, matching this project's convention elsewhere of
// one source of truth per shared wire/ABI constant with the C side (see
// internal/dataplane/bpf's ActionForward/ActionDrop/ActionEnrich, which
// mirror ACTION_FORWARD/ACTION_DROP/ACTION_ENRICH the same way).
const enrichReinjectSentinel = 0xFFFFFFFF

// xdpContext mirrors the kernel's struct xdp_md field-for-field (six
// consecutive __u32 fields: data, data_end, data_meta, ingress_ifindex,
// rx_queue_index, egress_ifindex — linux/bpf.h). Defined locally rather
// than imported: cilium/ebpf's own equivalent (sys.XdpMd, used by
// $GOMODCACHE/github.com/cilium/ebpf@v0.21.0/examples/xdp_live_frame)
// lives under that module's internal/ package tree and cannot be
// imported from outside it. ebpf.RunOptions.Context is marshalled via
// encoding/binary in native byte order against whatever struct is
// passed (github.com/cilium/ebpf@v0.21.0/prog.go's Run/run), so any
// struct with this exact field layout works, and this project needs to
// set exactly two of the six fields (IngressIfindex, RxQueueIndex).
type xdpContext struct {
	Data           uint32
	DataEnd        uint32
	DataMeta       uint32
	IngressIfindex uint32
	RxQueueIndex   uint32
	EgressIfindex  uint32
}

// RingbufSocket is rxSocket's real implementation: reads frames
// ACTION_ENRICH diverted into a BPF_MAP_TYPE_RINGBUF map (upf_enrich_ul_rb
// or upf_enrich_dl_rb — see ebpf/xdp_upf_gtpu.c's doc comment on those
// maps). Replaces Stage F Phase 14b's AF_XDP socket: a ring buffer needs
// no interface/queue binding at all, only the already-loaded BPF map
// handle (internal/dataplane/bpf.XDPDataplane.EnrichUplinkRingbuf /
// EnrichDownlinkRingbuf).
//
// This sandbox cannot load a real BPF program at all (no CAP_BPF in this
// unprivileged LXC container — the standing Phase 4 limitation), so a
// real ringbuf.Reader is never exercised here; this type is reviewed but
// not runtime-tested, same untestable-I/O-boundary framing this package
// has used since Phase 14c (see Runner/rxSocket's doc comments).
type RingbufSocket struct {
	rd *ringbuf.Reader
}

// NewRingbufSocket opens a ringbuf.Reader against m.
func NewRingbufSocket(m *ebpf.Map) (*RingbufSocket, error) {
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return nil, fmt.Errorf("enrichrunner: open ringbuf reader: %w", err)
	}
	return &RingbufSocket{rd: rd}, nil
}

// ReadFrame blocks until the next record is available and returns a copy
// of the real frame bytes it carries — decoding the C side's struct
// enrich_frame{ __u32 len; __u8 data[enrichMaxFrameLen]; } envelope
// (see that struct's doc comment in ebpf/xdp_upf_gtpu.c for why the
// frame can't be written to the ring buffer as a bare byte slice).
func (s *RingbufSocket) ReadFrame() ([]byte, error) {
	rec, err := s.rd.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil, err
		}
		return nil, fmt.Errorf("enrichrunner: ringbuf read: %w", err)
	}
	return decodeEnrichFrame(rec.RawSample)
}

// decodeEnrichFrame is ReadFrame's pure decode step, split out so it can
// be unit-tested without a real kernel ringbuf map (this sandbox has no
// CAP_BPF — see RingbufSocket's doc comment).
func decodeEnrichFrame(raw []byte) ([]byte, error) {
	if len(raw) < enrichLenFieldSize {
		return nil, fmt.Errorf("enrichrunner: ringbuf record too short for length field: %d bytes", len(raw))
	}
	frameLen := binary.NativeEndian.Uint32(raw[:enrichLenFieldSize])
	end := enrichLenFieldSize + uint64(frameLen)
	if frameLen > enrichMaxFrameLen || end > uint64(len(raw)) {
		return nil, fmt.Errorf("enrichrunner: ringbuf record length field %d out of bounds (record is %d bytes)", frameLen, len(raw))
	}
	return raw[enrichLenFieldSize:end], nil
}

func (s *RingbufSocket) Close() error { return s.rd.Close() }

// DualRingbufSocket fans two RingbufSockets (uplink, downlink) into the
// single rxSocket stream Runner needs — see New's doc comment for why
// Runner must read both directions through one instance sharing one
// flowTable, rather than running two independent Runners.
type DualRingbufSocket struct {
	frames chan []byte
	errs   chan error
	done   chan struct{}
	ul, dl *RingbufSocket
}

// NewDualRingbufSocket starts one reader goroutine per direction, each
// feeding the shared ReadFrame() stream.
func NewDualRingbufSocket(ul, dl *RingbufSocket) *DualRingbufSocket {
	s := &DualRingbufSocket{
		frames: make(chan []byte),
		errs:   make(chan error, 2),
		done:   make(chan struct{}),
		ul:     ul,
		dl:     dl,
	}
	go s.pump(ul)
	go s.pump(dl)
	return s
}

func (s *DualRingbufSocket) pump(rd *RingbufSocket) {
	for {
		f, err := rd.ReadFrame()
		if err != nil {
			select {
			case s.errs <- err:
			case <-s.done:
			}
			return
		}
		select {
		case s.frames <- f:
		case <-s.done:
			return
		}
	}
}

// ReadFrame returns the next frame from either direction, or the first
// error either reader produced (e.g. Close()).
func (s *DualRingbufSocket) ReadFrame() ([]byte, error) {
	select {
	case f := <-s.frames:
		return f, nil
	case err := <-s.errs:
		return nil, err
	}
}

// Close stops both reader goroutines and closes both underlying readers.
func (s *DualRingbufSocket) Close() error {
	close(s.done)
	err1 := s.ul.Close()
	err2 := s.dl.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// LiveFrameTXSocket is txSocket's real implementation: hands a rebuilt
// frame back to the kernel via BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES)
// against prog, rather than writing it to any network device. Replaces
// Stage F Phase 14c's veth-pair AF_PACKET injection socket — see this
// package's doc comment and
// docs/compliance/header-enrichment-ringbuf-live-frames.md for why no
// dedicated interface is needed at all.
//
// Two distinct instances exist, constructed with different (prog,
// ingressIfindex, sentinel) combinations — see NewUplinkReinjectSocket /
// NewDownlinkReinjectSocket:
//   - Uplink: prog is the real xdp_upf_gtpu_func program (so the
//     proxy-modified HTTP request still gets real decap/FIB/QER/DSCP
//     treatment before transmit); RxQueueIndex is set to
//     enrichReinjectSentinel so ACTION_ENRICH does not re-divert it.
//   - Downlink: prog is the trivial xdp_reinject_tx program (the frame
//     is already fully processed — see that program's own doc comment);
//     RxQueueIndex is left at its zero value, since this frame never
//     reaches ACTION_ENRICH's classification logic at all.
//
// IngressIfindex is set to this UPF's real S5/S8-U interface ifindex in
// both cases — not a synthetic value — because the uplink case still
// needs it as real bpf_fib_lookup input, and BPF_F_TEST_XDP_LIVE_FRAMES's
// actual packet transmission targets whatever device ctx_in.
// ingress_ifindex names (confirmed against
// $GOMODCACHE/github.com/cilium/ebpf@v0.21.0/examples/xdp_live_frame/
// main.go, which sets IngressIfindex to the real attached interface's
// own index for exactly this reason).
type LiveFrameTXSocket struct {
	prog           *ebpf.Program
	ingressIfindex uint32
	rxQueueIndex   uint32
}

// NewUplinkReinjectSocket re-injects via the real production program.
func NewUplinkReinjectSocket(prog *ebpf.Program, s5uIfindex uint32) *LiveFrameTXSocket {
	return &LiveFrameTXSocket{prog: prog, ingressIfindex: s5uIfindex, rxQueueIndex: enrichReinjectSentinel}
}

// NewDownlinkReinjectSocket re-injects via the trivial always-XDP_TX
// program (the frame needs no further classification/processing).
func NewDownlinkReinjectSocket(reinjectProg *ebpf.Program, s5uIfindex uint32) *LiveFrameTXSocket {
	return &LiveFrameTXSocket{prog: reinjectProg, ingressIfindex: s5uIfindex}
}

func (s *LiveFrameTXSocket) WriteFrame(frame []byte) error {
	ctx := xdpContext{IngressIfindex: s.ingressIfindex, RxQueueIndex: s.rxQueueIndex}
	_, err := s.prog.Run(&ebpf.RunOptions{
		Data:    frame,
		Context: &ctx,
		Flags:   unix.BPF_F_TEST_XDP_LIVE_FRAMES,
		Repeat:  1,
	})
	if err != nil {
		return fmt.Errorf("enrichrunner: BPF_PROG_RUN live-frame re-injection: %w", err)
	}
	return nil
}
