//go:build linux

package neigh

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// record builds a struct upf_neigh_req exactly as ebpf/xdp_upf_gtpu.c's
// request_neigh fills it.
func record(ifindex uint32, family uint8, addr netip.Addr) []byte {
	b := make([]byte, recordLen)
	binary.NativeEndian.PutUint32(b[0:4], ifindex)
	b[4] = family
	copy(b[8:], addr.AsSlice())
	return b
}

func TestParseRequest(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, c := range []struct {
		name    string
		rec     []byte
		want    Request
		wantErr bool
	}{
		{"ipv4", record(7, afInet, v4), Request{7, v4}, false},
		{"ipv6", record(9, afInet6, v6), Request{9, v6}, false},
		{"short", record(7, afInet, v4)[:recordLen-1], Request{}, true},
		{"ifindex 0", record(0, afInet, v4), Request{}, true},
		{"unknown family", record(7, 3, v4), Request{}, true},
		{"unspecified", record(7, afInet, netip.IPv4Unspecified()), Request{}, true},
	} {
		got, err := ParseRequest(c.rec)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: got %+v, %v; want %+v, error=%v", c.name, got, err, c.want, c.wantErr)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add(record(7, afInet, netip.MustParseAddr("192.0.2.1")))
	f.Add(record(9, afInet6, netip.MustParseAddr("2001:db8::1")))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := ParseRequest(b)
		if err == nil && (req.Ifindex <= 0 || !req.Addr.IsValid() || req.Addr.IsUnspecified()) {
			t.Fatalf("accepted invalid request %+v", req)
		}
	})
}

// chanSource is a Source fed by a test.
type chanSource struct {
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
}

func newChanSource() *chanSource {
	return &chanSource{ch: make(chan []byte), closed: make(chan struct{})}
}

func (s *chanSource) Read() ([]byte, error) {
	select {
	case b := <-s.ch:
		return b, nil
	case <-s.closed:
		return nil, ErrClosed
	}
}

func (s *chanSource) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// TestResolver_TriggersEachValidReport: valid reports reach the trigger
// in order, a bad record is skipped, and cancelling ctx stops Run.
func TestResolver_TriggersEachValidReport(t *testing.T) {
	src := newChanSource()
	got := make(chan Request, 4)
	r := New(src, func(req Request) error { got <- req; return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("2001:db8::2")
	src.ch <- record(3, afInet, a)
	src.ch <- []byte{1, 2, 3} // bad record: logged and skipped
	src.ch <- record(4, afInet6, b)
	for _, want := range []Request{{3, a}, {4, b}} {
		select {
		case req := <-got:
			if req != want {
				t.Fatalf("trigger got %+v, want %+v", req, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("trigger not called for %+v", want)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v after cancel, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}

// TestNetlinkTrigger_StartsResolution runs NetlinkTrigger against a real
// kernel neighbour table in a private network namespace: a next hop with
// no entry gets one in a resolving state (INCOMPLETE, as the kernel has
// sent an ARP request nobody answers). Skips when the environment cannot
// create namespaces.
func TestNetlinkTrigger_StartsResolution(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatalf("netns.Get: %v", err)
	}
	defer orig.Close()
	ns, err := netns.New()
	if err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	defer func() {
		_ = netns.Set(orig)
		_ = ns.Close()
	}()

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "nt0"}, PeerName: "nt1"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("cannot create a veth pair: %v", err)
	}
	link, err := netlink.LinkByName("nt0")
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	peer, _ := netlink.LinkByName("nt1")
	addr, _ := netlink.ParseAddr("198.51.100.1/24")
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	for _, l := range []netlink.Link{link, peer} {
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatalf("LinkSetUp: %v", err)
		}
	}

	nextHop := netip.MustParseAddr("198.51.100.2")
	if err := NetlinkTrigger(Request{Ifindex: link.Attrs().Index, Addr: nextHop}); err != nil {
		t.Fatalf("NetlinkTrigger: %v", err)
	}
	neighs, err := netlink.NeighList(link.Attrs().Index, netlink.FAMILY_V4)
	if err != nil {
		t.Fatalf("NeighList: %v", err)
	}
	for _, n := range neighs {
		if n.IP.Equal(net.IP(nextHop.AsSlice())) {
			if n.State&(netlink.NUD_INCOMPLETE|netlink.NUD_FAILED) == 0 {
				t.Fatalf("next hop state = %#x, want INCOMPLETE (resolution started)", n.State)
			}
			return
		}
	}
	t.Fatalf("no neighbour entry for %s after NetlinkTrigger: resolution was not started", nextHop)
}
