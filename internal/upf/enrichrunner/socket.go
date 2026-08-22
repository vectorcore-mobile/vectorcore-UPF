//go:build linux

package enrichrunner

import (
	"fmt"

	"github.com/asavie/xdp"
	"golang.org/x/sys/unix"
)

// AFXDPSocket is rxSocket's real implementation: an AF_XDP socket bound
// to the interface/queue ebpf/xdp_upf_gtpu.c's ACTION_ENRICH redirects
// into via upf_enrich_xsks_map. Uses github.com/asavie/xdp — chosen over
// extending github.com/cilium/ebpf (already this project's dependency for
// all other BPF loading) because cilium/ebpf v0.21.0 (confirmed by
// listing its actual package tree this phase) has no AF_XDP socket
// support at all — only asm/btf/link/rlimit and internal packages, no
// xdp/xsk package — so there was no "extend the existing dependency"
// option to prefer; a new dependency was unavoidable for this specific
// piece. Exported (Stage F Phase 14c) so cmd/vectorcore-upf/main.go can
// hold a named reference to it (for FD()/Close()) rather than only the
// unexported rxSocket interface it also satisfies.
//
// This sandbox cannot create a real AF_XDP socket (no kernel networking
// capability at all in this unprivileged LXC container — a strictly
// harder requirement than the plain CAP_BPF gap documented since Phase 4,
// which only blocks *loading* a BPF program, not general raw networking).
// This type is therefore reviewed but not exercised here — see
// Runner/rxSocket's doc comments for how the untestable I/O boundary was
// kept as small as possible.
type AFXDPSocket struct {
	xsk *xdp.Socket
}

// NewAFXDPSocket opens an AF_XDP socket on ifindex/queueID and fills its
// RX ring so frames can arrive.
func NewAFXDPSocket(ifindex, queueID int) (*AFXDPSocket, error) {
	xsk, err := xdp.NewSocket(ifindex, queueID, nil)
	if err != nil {
		return nil, fmt.Errorf("enrichrunner: open AF_XDP socket (ifindex=%d queue=%d): %w", ifindex, queueID, err)
	}
	xsk.Fill(xsk.GetDescs(xsk.NumFreeFillSlots()))
	return &AFXDPSocket{xsk: xsk}, nil
}

// FD is the socket file descriptor the loader registers into
// upf_enrich_xsks_map (BPF_MAP_TYPE_XSKMAP, keyed by RX queue index —
// see ebpf/xdp_upf_gtpu.c's map doc comment) so bpf_redirect_map can
// deliver frames here.
func (s *AFXDPSocket) FD() int { return s.xsk.FD() }

// ReadFrame blocks (via Poll) until at least one frame is available and
// returns a copy of the first one, replenishing the fill ring afterward
// so the socket keeps receiving.
func (s *AFXDPSocket) ReadFrame() ([]byte, error) {
	for {
		n, _, err := s.xsk.Poll(-1)
		if err != nil {
			return nil, fmt.Errorf("enrichrunner: AF_XDP poll: %w", err)
		}
		if n == 0 {
			continue
		}
		descs := s.xsk.Receive(n)
		frame := append([]byte(nil), s.xsk.GetFrame(descs[0])...)
		s.xsk.Fill(s.xsk.GetDescs(s.xsk.NumFreeFillSlots()))
		return frame, nil
	}
}

func (s *AFXDPSocket) Close() error { return s.xsk.Close() }

// VethInjectSocket is txSocket's real implementation: a raw AF_PACKET
// socket bound to the local end of the enrichment loopback veth pair
// (see ebpf/xdp_upf_gtpu.c's enrich_loopback_ifindex doc comment — the
// XDP program is attached to the *peer* end, so a frame written here
// re-ingresses through it exactly like organic traffic). Exported (Stage
// F Phase 14c) for the same reason as AFXDPSocket above.
type VethInjectSocket struct {
	fd int
}

// NewVethInjectSocket opens a raw AF_PACKET/SOCK_RAW socket bound to
// ifindex (the veth pair's local-end ifindex). ETH_P_ALL so this can
// inject an already-fully-formed Ethernet frame (outer Ethernet header
// included, per Frame.Rebuild's output) without the kernel re-adding one.
func NewVethInjectSocket(ifindex int) (*VethInjectSocket, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("enrichrunner: open AF_PACKET socket: %w", err)
	}
	sa := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifindex}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("enrichrunner: bind AF_PACKET socket to ifindex %d: %w", ifindex, err)
	}
	return &VethInjectSocket{fd: fd}, nil
}

func (s *VethInjectSocket) WriteFrame(frame []byte) error {
	_, err := unix.Write(s.fd, frame)
	return err
}

func (s *VethInjectSocket) Close() error { return unix.Close(s.fd) }

func htons(v uint16) uint16 { return v<<8 | v>>8 }
