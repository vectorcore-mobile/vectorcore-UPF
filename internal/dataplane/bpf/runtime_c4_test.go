//go:build linux

package bpf

// Runtime tests for audit C-4 (allow-list filters and ACTION_REDIRECT).
// Like the rest of the runtime tests they need real BPF and skip where it
// is unavailable (requireRoot); they compile everywhere.

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// TestBPFUplinkAllowList: a DROP rule with an allow-list forwards what a
// FORWARD filter matches (counted on the filter's counter), drops what a
// DROP filter matches first, and drops the rest.
func TestBPFUplinkAllowList(t *testing.T) {
	h := newHarness(t)
	ueIP := netip.MustParseAddr("10.90.0.41")
	const teid, ruleCounter, allowCounter, denyCounter = 0x4100, 41, 42, 43
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })
	for _, id := range []uint32{ruleCounter, allowCounter, denyCounter} {
		if err := dp.InitStats(id); err != nil {
			t.Fatalf("InitStats: %v", err)
		}
	}
	peer := mustAddr(h.sgiPeer.ip)
	// buildIPFrame's T-PDU is UDP 40000 -> 9.
	if err := dp.InstallFilter(ruleCounter, 0, Filter{Remote: netip.PrefixFrom(peer, 32), Protocol: unix.IPPROTO_UDP,
		RemotePortLo: 7, RemotePortHi: 7, LocalPortHi: 0xFFFF, Action: ActionDrop, CounterID: denyCounter}); err != nil {
		t.Fatalf("InstallFilter: %v", err)
	}
	if err := dp.InstallFilter(ruleCounter, 1, Filter{Remote: netip.PrefixFrom(peer, 24).Masked(), Protocol: unix.IPPROTO_UDP,
		RemotePortLo: 9, RemotePortHi: 9, LocalPortLo: 40000, LocalPortHi: 40000, Action: ActionForward, CounterID: allowCounter}); err != nil {
		t.Fatalf("InstallFilter: %v", err)
	}
	if err := dp.InstallULRule(teid, ueIP, netip.Addr{}, ActionDrop, ruleCounter, QER{GateOpen: true}, FilterSetRef{ID: ruleCounter, N: 2}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}
	inner := stripEth(buildIPFrame(nil, nil, ueIP.AsSlice(), h.sgiPeer.ip, []byte("allowed")))
	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner), 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got, ok := captureIP(captureFd); !ok || string(got.payload) != "allowed" {
		t.Fatalf("allowed packet not forwarded (%v)", ok)
	}
	if p, _, _ := dp.ReadStats(allowCounter); p != 1 {
		t.Fatalf("allow-list counter %d, want 1", p)
	}

	// Remove the permit filter: the same packet now falls to the DROP rule.
	if err := dp.InstallULRule(teid, ueIP, netip.Addr{}, ActionDrop, ruleCounter, QER{GateOpen: true}, FilterSetRef{ID: ruleCounter, N: 1}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}
	if err := unix.Send(injectFd, buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner), 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if _, ok := captureIP(captureFd); ok {
		t.Fatal("packet forwarded by a DROP rule with no matching filter")
	}
}

// TestBPFUplinkRedirect: an ACTION_REDIRECT rule hands TCP/80 frames to
// upf_redirect_rb (still encapsulated) and forwards nothing.
func TestBPFUplinkRedirect(t *testing.T) {
	h := newHarness(t)
	ueIP := netip.MustParseAddr("10.90.0.42")
	const teid, counter = 0x4200, 44
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })
	if err := dp.InitStats(counter); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallULRule(teid, ueIP, netip.Addr{}, ActionRedirect, counter, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}
	rd, err := ringbuf.NewReader(dp.RedirectRingbuf())
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })

	// Inner IPv4/TCP SYN to port 80.
	inner := make([]byte, 40)
	inner[0], inner[8], inner[9] = 0x45, 64, unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(inner[2:], 40)
	copy(inner[12:16], ueIP.AsSlice())
	copy(inner[16:20], h.sgiPeer.ip.To4())
	binary.BigEndian.PutUint16(inner[10:], ipv4Checksum(inner[:20]))
	binary.BigEndian.PutUint16(inner[20:], 40001)
	binary.BigEndian.PutUint16(inner[22:], 80)
	inner[32], inner[33] = 5<<4, 0x02
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	rd.SetDeadline(time.Now().Add(testTimeout))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("no frame on upf_redirect_rb: %v", err)
	}
	n := binary.NativeEndian.Uint32(rec.RawSample[:4])
	if int(n) != len(frame) {
		t.Fatalf("redirected frame length %d, want %d", n, len(frame))
	}
	if _, ok := captureIP(captureFd); ok {
		t.Fatal("redirected frame was also forwarded")
	}
}
