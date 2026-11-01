//go:build linux

// Package neigh resolves the next hops the XDP dataplane could not
// forward to (audit M-10). bpf_fib_lookup only reads the kernel's
// neighbour table; it never starts ARP/ND. When a next hop has no valid
// entry, ebpf/xdp_upf_gtpu.c drops the packet and reports the next hop on
// the upf_neigh_rb ring buffer (at most once per second per next hop).
// Resolver reads those reports and asks the kernel to resolve each one —
// RTM_NEWNEIGH with NTF_USE, the same as `ip neigh replace ADDR dev DEV
// use`, which makes the kernel treat the entry as used and start
// resolution. Once the entry is valid, the fast path forwards again.
package neigh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/vishvananda/netlink"
)

// Address families in struct upf_neigh_req — ebpf/xdp_upf_gtpu.c's
// UPF_AF_INET/UPF_AF_INET6 (the POSIX AF_INET/AF_INET6 values).
const (
	afInet  = 2
	afInet6 = 10
)

// recordLen is sizeof(struct upf_neigh_req): __u32 ifindex, __u8 family,
// 3 pad bytes, __u8 addr[16].
const recordLen = 24

// Request is one unresolved next hop.
type Request struct {
	Ifindex int
	Addr    netip.Addr
}

// ParseRequest decodes one upf_neigh_req ring buffer record. ifindex is
// in host byte order (the XDP program writes the field natively); addr is
// network byte order.
func ParseRequest(b []byte) (Request, error) {
	if len(b) < recordLen {
		return Request{}, fmt.Errorf("neigh: record is %d bytes, want %d", len(b), recordLen)
	}
	ifindex := binary.NativeEndian.Uint32(b[0:4])
	if ifindex == 0 || ifindex > 1<<31-1 {
		return Request{}, fmt.Errorf("neigh: invalid ifindex %d", ifindex)
	}
	var addr netip.Addr
	switch b[4] {
	case afInet:
		addr = netip.AddrFrom4([4]byte(b[8:12]))
	case afInet6:
		addr = netip.AddrFrom16([16]byte(b[8:24]))
	default:
		return Request{}, fmt.Errorf("neigh: unknown address family %d", b[4])
	}
	if addr.IsUnspecified() {
		return Request{}, errors.New("neigh: unspecified next-hop address")
	}
	return Request{Ifindex: int(ifindex), Addr: addr}, nil
}

// Source yields raw ring buffer records. Read blocks; after Close it
// returns ErrClosed.
type Source interface {
	Read() ([]byte, error)
	Close() error
}

// ErrClosed is returned by Source.Read after Close.
var ErrClosed = errors.New("neigh: source closed")

// Trigger asks the kernel to resolve one next hop.
type Trigger func(Request) error

// NetlinkTrigger starts resolution of req's next hop: RTM_NEWNEIGH with
// NLM_F_CREATE|NLM_F_REPLACE and the NTF_USE flag. With NTF_USE the
// kernel ignores the requested state and calls neigh_event_send on the
// entry (creating it if needed), which sends the ARP request or Neighbour
// Solicitation. An entry that is already valid is left as it is.
func NetlinkTrigger(req Request) error {
	family := netlink.FAMILY_V4
	if req.Addr.Is6() {
		family = netlink.FAMILY_V6
	}
	return netlink.NeighSet(&netlink.Neigh{
		LinkIndex: req.Ifindex,
		Family:    family,
		IP:        req.Addr.AsSlice(),
		Flags:     netlink.NTF_USE,
	})
}

// Resolver turns XDP next-hop reports into resolution requests.
type Resolver struct {
	src     Source
	trigger Trigger
	log     *slog.Logger
}

// New returns a Resolver reading src and resolving with trigger.
func New(src Source, trigger Trigger, log *slog.Logger) *Resolver {
	return &Resolver{src: src, trigger: trigger, log: log}
}

// Run handles reports until ctx is cancelled or src fails.
func (r *Resolver) Run(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = r.src.Close()
	}()
	for {
		rec, err := r.src.Read()
		if err != nil {
			if errors.Is(err, ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("neigh: read: %w", err)
		}
		r.handle(rec)
	}
}

func (r *Resolver) handle(rec []byte) {
	req, err := ParseRequest(rec)
	if err != nil {
		r.log.Warn("neighbour resolution: bad report from the dataplane", "error", err)
		return
	}
	if err := r.trigger(req); err != nil {
		r.log.Warn("neighbour resolution: request failed", "ifindex", req.Ifindex, "next_hop", req.Addr, "error", err)
		return
	}
	r.log.Debug("neighbour resolution: next hop unresolved, resolution started", "ifindex", req.Ifindex, "next_hop", req.Addr)
}

// ringbufSource adapts a cilium/ebpf ring buffer reader to Source.
type ringbufSource struct{ rd *ringbuf.Reader }

// NewRingbufSource opens the dataplane's upf_neigh_rb map
// (internal/dataplane/bpf.XDPDataplane.NeighRequestRingbuf).
func NewRingbufSource(m *ebpf.Map) (Source, error) {
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return nil, fmt.Errorf("neigh: open ring buffer: %w", err)
	}
	return ringbufSource{rd: rd}, nil
}

func (s ringbufSource) Read() ([]byte, error) {
	rec, err := s.rd.Read()
	if errors.Is(err, ringbuf.ErrClosed) {
		return nil, ErrClosed
	}
	if err != nil {
		return nil, err
	}
	return rec.RawSample, nil
}

func (s ringbufSource) Close() error { return s.rd.Close() }
