//go:build linux

package bpf

// Runtime test for audit C-5's Error Indication path in drop mode (TS
// 29.281 §7.3.1). Like the rest of runtime_test.go it needs real BPF and
// skips where it is unavailable (requireRoot).

import (
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"vectorcore-upf/internal/upf/gtpu"
)

// TestBPFUnknownTEIDDropReports: with unknown_teid_drop set, a G-PDU for
// an unknown TEID is dropped and reported on upf_teid_rb with its TEID and
// outer addresses (so userspace can return an Error Indication); TEID 0 is
// dropped without a report.
func TestBPFUnknownTEIDDropReports(t *testing.T) {
	h := newHarness(t)
	ueIP := netip.MustParseAddr("10.90.0.31")
	dp := newUplinkDataplane(t, h, 0x3100, ueIP, 31)
	if err := dp.ConfigureConfig(true, false, 0); err != nil {
		t.Fatalf("ConfigureConfig: %v", err)
	}
	rd, err := ringbuf.NewReader(dp.UnknownTEIDRingbuf())
	if err != nil {
		t.Fatalf("ringbuf.NewReader: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })

	inner := stripEth(buildIPFrame(nil, nil, ueIP.AsSlice(), h.sgiPeer.ip, []byte("x")))
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	for _, teid := range []uint32{0, 0xBADC0DE} {
		frame := buildGPDUFrameWithOptional(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, 0, 0, teid, nil, inner)
		if err := unix.Send(injectFd, frame, 0); err != nil {
			t.Fatalf("inject: %v", err)
		}
	}
	rd.SetDeadline(time.Now().Add(testTimeout))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("no unknown-TEID report: %v", err)
	}
	rep, err := gtpu.ParseUnknownTEIDReport(rec.RawSample)
	if err != nil {
		t.Fatalf("ParseUnknownTEIDReport: %v", err)
	}
	src, _ := netip.AddrFromSlice(h.s5uPeer.ip.To4())
	dst, _ := netip.AddrFromSlice(h.s5u.ip.To4())
	if rep.TEID != 0xBADC0DE || rep.Src != src || rep.Dst != dst {
		t.Fatalf("report %+v, want TEID 0xbadc0de from %s to %s (the TEID 0 G-PDU must not be reported)", rep, src, dst)
	}
}
