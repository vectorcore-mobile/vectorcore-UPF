//go:build linux

package bpf

// Runtime tests for audit H-5 (G-PDUs with S/PN/E) and M-10 (next-hop
// neighbour resolution). Like the rest of runtime_test.go they need real
// BPF and skip where it is unavailable (requireRoot).

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"vectorcore-upf/internal/upf/neigh"
)

func newUplinkDataplane(t *testing.T, h *harness, teid uint32, ueIP netip.Addr, counterID uint32) *XDPDataplane {
	t.Helper()
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallULRule(teid, ueIP, netip.Addr{}, ActionForward, counterID, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}
	return dp
}

// TestBPFUplinkDecapsulationOptionalFields (H-5): each S/PN/E shape is
// decapsulated to the same inner packet, and the URR byte count is the
// T-PDU only (no optional fields or extension headers, audit H-6).
// Header shapes per TS 29.281 Figure 5.1-1 and Figures 5.2.2.2-1 /
// 5.2.2.2A-1, as in internal/upf/gtpu's golden vectors.
func TestBPFUplinkDecapsulationOptionalFields(t *testing.T) {
	h := newHarness(t)
	ueIP := netip.MustParseAddr("10.90.0.21")
	const teid = 0x2100
	dp := newUplinkDataplane(t, h, teid, ueIP, 21)
	inner := stripEth(buildIPFrame(nil, nil, ueIP.AsSlice(), h.sgiPeer.ip, []byte("h5-payload")))

	cases := []struct {
		name     string
		flags    uint8
		optional []byte
	}{
		{"S", 0x02, []byte{0x00, 0x2A, 0x00, 0x00}},
		{"PN", 0x01, []byte{0x00, 0x00, 0x07, 0x00}},
		{"E PDCP PDU Number", 0x04, []byte{0, 0, 0, 0xC0, 0x01, 0x12, 0x34, 0x00}},
		{"E Long PDCP + PDU Session Container", 0x04, []byte{0, 0, 0, 0x03,
			0x02, 0, 0, 1, 0, 0, 0, 0x85, 0x01, 0x00, 0x09, 0x00}},
		{"E unknown, not comprehension-required", 0x04, []byte{0, 0, 0, 0x41, 0x01, 0xAA, 0xBB, 0x00}},
		// Chains longer than any fixed unroll: the walk has no length cap
		// below what the Length field can describe.
		{"E 5 PDCP PDU Number headers", 0x04, pdcpChain(5)},
		{"E 300 PDCP PDU Number headers", 0x04, pdcpChain(300)},
	}
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	for i, c := range cases {
		frame := buildGPDUFrameWithOptional(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, 0, c.flags, teid, c.optional, inner)
		captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
		if err := unix.Send(injectFd, frame, 0); err != nil {
			t.Fatalf("%s: inject: %v", c.name, err)
		}
		got, ok := captureIP(captureFd)
		if !ok {
			t.Fatalf("%s: no decapsulated packet within %s", c.name, testTimeout)
		}
		if string(got.payload) != "h5-payload" || !got.srcIP.Equal(ueIP.AsSlice()) {
			t.Fatalf("%s: got src %s payload %q", c.name, got.srcIP, got.payload)
		}
		packets, bytes, _ := dp.ReadStats(21)
		if packets != uint64(i+1) || bytes != uint64((i+1)*len(inner)) {
			t.Fatalf("%s: stats %d packets / %d bytes, want %d / %d (T-PDU only)", c.name, packets, bytes, i+1, (i+1)*len(inner))
		}
	}
}

// pdcpChain returns octets 9-12 (Next Extension Header Type 0xC0) and k
// PDCP PDU Number extension headers (Figure 5.2.2.2-1: length 0x01, two
// PDCP PDU number octets, Next Extension Header Type), the last ending
// the chain.
func pdcpChain(k int) []byte {
	b := []byte{0, 0, 0, 0xC0}
	for i := 0; i < k; i++ {
		next := byte(0xC0)
		if i == k-1 {
			next = 0x00
		}
		b = append(b, 0x01, 0x12, 0x34, next)
	}
	return b
}

// TestBPFUplinkExtensionHeadersNotForwarded (H-5): an unknown
// comprehension-required extension header is punted to the stack (where
// internal/upf/gtpu discards and logs it, TS 29.281 §5.2.1), and a
// malformed chain is dropped; neither reaches SGi.
func TestBPFUplinkExtensionHeadersNotForwarded(t *testing.T) {
	h := newHarness(t)
	ueIP := netip.MustParseAddr("10.90.0.22")
	const teid = 0x2200
	dp := newUplinkDataplane(t, h, teid, ueIP, 22)
	inner := stripEth(buildIPFrame(nil, nil, ueIP.AsSlice(), h.sgiPeer.ip, []byte("x")))

	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, 300*time.Millisecond)
	for _, opt := range [][]byte{
		{0, 0, 0, 0x86, 0x01, 0xAA, 0xBB, 0x00}, // unknown, comprehension required
		{0, 0, 0, 0xC0, 0x00, 0x00, 0x00, 0x00}, // extension length 0
	} {
		frame := buildGPDUFrameWithOptional(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, 0, 0x04, teid, opt, inner)
		if err := unix.Send(injectFd, frame, 0); err != nil {
			t.Fatalf("inject: %v", err)
		}
	}
	if _, ok := captureIP(captureFd); ok {
		t.Fatal("a G-PDU the fast path must not decapsulate was forwarded to SGi")
	}
	if packets, _, _ := dp.ReadStats(22); packets != 0 {
		t.Fatalf("stats counted %d packets, want 0", packets)
	}
}

// TestBPFUplinkNoNeighResolves (M-10): with the SGi next hop's neighbour
// entry removed, the first G-PDU is dropped and its next hop reported;
// the resolver starts ARP, the peer answers, and a later G-PDU is
// forwarded.
func TestBPFUplinkNoNeighResolves(t *testing.T) {
	h := newHarness(t)
	ueIP := netip.MustParseAddr("10.90.0.23")
	const teid = 0x2300
	dp := newUplinkDataplane(t, h, teid, ueIP, 23)
	if err := netlink.NeighDel(&netlink.Neigh{LinkIndex: h.sgi.ifindex, Family: netlink.FAMILY_V4, IP: h.sgiPeer.ip}); err != nil {
		t.Fatalf("NeighDel: %v", err)
	}

	src, err := neigh.NewRingbufSource(dp.NeighRequestRingbuf())
	if err != nil {
		t.Fatalf("NewRingbufSource: %v", err)
	}
	reported := make(chan neigh.Request, 4)
	trigger := func(r neigh.Request) error { reported <- r; return neigh.NetlinkTrigger(r) }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = neigh.New(src, trigger, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(ctx) }()

	inner := stripEth(buildIPFrame(nil, nil, ueIP.AsSlice(), h.sgiPeer.ip, []byte("m10")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	select {
	case r := <-reported:
		if r.Ifindex != h.sgi.ifindex || !net.IP(r.Addr.AsSlice()).Equal(h.sgiPeer.ip) {
			t.Fatalf("reported %+v, want ifindex %d next hop %s", r, h.sgi.ifindex, h.sgiPeer.ip)
		}
	case <-time.After(testTimeout):
		t.Fatal("NO_NEIGH next hop was not reported")
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, 200*time.Millisecond)
		if err := unix.Send(injectFd, frame, 0); err != nil {
			t.Fatalf("inject: %v", err)
		}
		if _, ok := captureIP(captureFd); ok {
			return
		}
	}
	t.Fatal("uplink still not forwarded after neighbour resolution was triggered")
}
