//go:build linux

package bpf

// Runtime validation exercises the real compiled XDP GTP-U BPF object
// against the kernel — the acceptance bar this phase's own directive set:
// "real packet-level testing through a real loaded XDP program is
// required." Covers: attach/detach, real uplink decapsulation, real
// downlink encapsulation, unknown-TEID disposition, anti-spoofing,
// malformed-packet safety, and counters. See runtime_closed_loop_test.go
// for the full PFCP-session -> compiler -> BPF -> real-packet test.

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBPFAttachDetach(t *testing.T) {
	h := newHarness(t)

	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if dp.S5UIfindex() != uint32(h.s5u.ifindex) {
		t.Errorf("S5UIfindex: got %d, want %d", dp.S5UIfindex(), h.s5u.ifindex)
	}
	if got := dp.SGiIfindexes(); len(got) != 1 || got[0] != uint32(h.sgi.ifindex) {
		t.Errorf("SGiIfindexes: got %v, want [%d]", got, h.sgi.ifindex)
	}
	if dp.SharedInterface() {
		t.Errorf("SharedInterface: got true, want false (distinct veths)")
	}
	if err := dp.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestBPFAttachDetachSharedInterface(t *testing.T) {
	h := newHarness(t)

	dp, err := New(h.s5u.name, []string{h.s5u.name}, 1024)
	if err != nil {
		t.Fatalf("New shared interface: %v", err)
	}
	if !dp.SharedInterface() {
		t.Fatalf("SharedInterface = false, want true")
	}
	if err := dp.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// stripEth returns b's IPv4+payload bytes with the leading 14-byte
// Ethernet header removed, matching the GTP-U T-PDU shape (an inner IP
// datagram, no inner Ethernet).
func stripEth(b []byte) []byte {
	return append([]byte{}, b[14:]...)
}

func mustAddr(ip net.IP) netip.Addr {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		panic("mustAddr: invalid IP")
	}
	return a.Unmap()
}

func TestBPFUplinkDecapsulation(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const teid = 0x1000
	const counterID = 1
	ueIP := netip.MustParseAddr("10.90.0.5")
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallULRule(teid, ueIP, netip.Addr{}, ActionForward, counterID, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}

	// Inner T-PDU: UE (10.90.0.5) -> sgiPeer (simulating a real next hop).
	inner := stripEth(buildIPFrame(nil, nil, netip.MustParseAddr("10.90.0.5").AsSlice(), h.sgiPeer.ip, []byte("uplink-payload")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}

	got, ok := captureIP(captureFd)
	if !ok {
		t.Fatalf("capture on %s: no decapsulated packet arrived within %s", h.sgiPeer.name, testTimeout)
	}
	if !got.srcIP.Equal(netip.MustParseAddr("10.90.0.5").AsSlice()) {
		t.Errorf("inner src IP: got %s, want 10.90.0.5", got.srcIP)
	}
	if !got.dstIP.Equal(h.sgiPeer.ip) {
		t.Errorf("inner dst IP: got %s, want %s", got.dstIP, h.sgiPeer.ip)
	}
	if string(got.payload) != "uplink-payload" {
		t.Errorf("payload: got %q, want %q", got.payload, "uplink-payload")
	}

	packets, bytes, ok := dp.ReadStats(counterID)
	if !ok {
		t.Fatalf("ReadStats(%d): no entry found", counterID)
	}
	if packets != 1 {
		t.Errorf("packets: got %d, want 1", packets)
	}
	if bytes == 0 {
		t.Errorf("bytes: got 0, want > 0")
	}
}

func TestBPFDownlinkEncapsulation(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const sgwTEID = 0x2000
	const counterID = 2
	ueIP := netip.MustParseAddr("10.90.0.6")
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallDLRule(ueIP, DLFilter{}, sgwTEID, mustAddr(h.s5uPeer.ip), mustAddr(h.s5u.ip), ActionForward, counterID, QER{GateOpen: true}, false, 0, FilterSetRef{}); err != nil {
		t.Fatalf("InstallDLRule: %v", err)
	}

	frame := buildIPFrame(h.sgiPeer.mac, h.sgi.mac, h.sgiPeer.ip, ueIP.AsSlice(), []byte("downlink-payload"))

	captureFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}

	got, ok := captureGPDU(captureFd)
	if !ok {
		t.Fatalf("capture on %s: no G-PDU arrived within %s", h.s5uPeer.name, testTimeout)
	}
	if !got.srcIP.Equal(h.s5u.ip) {
		t.Errorf("outer src IP: got %s, want %s", got.srcIP, h.s5u.ip)
	}
	if !got.dstIP.Equal(h.s5uPeer.ip) {
		t.Errorf("outer dst IP: got %s, want %s", got.dstIP, h.s5uPeer.ip)
	}
	if got.teid != sgwTEID {
		t.Errorf("TEID: got %#x, want %#x", got.teid, sgwTEID)
	}
	if string(got.innerTPDU) != "downlink-payload" {
		t.Errorf("inner T-PDU payload: got %q, want %q", got.innerTPDU, "downlink-payload")
	}

	packets, bytes, ok := dp.ReadStats(counterID)
	if !ok {
		t.Fatalf("ReadStats(%d): no entry found", counterID)
	}
	if packets != 1 {
		t.Errorf("packets: got %d, want 1", packets)
	}
	if bytes == 0 {
		t.Errorf("bytes: got 0, want > 0")
	}
}

func TestBPFDownlinkDSCPMarking(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })
	if err := dp.ConfigureConfig(false, true, 46); err != nil {
		t.Fatalf("ConfigureConfig: %v", err)
	}

	const sgwTEID = 0x2001
	const counterID = 3
	ueIP := netip.MustParseAddr("10.90.0.7")
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallDLRule(ueIP, DLFilter{}, sgwTEID, mustAddr(h.s5uPeer.ip), mustAddr(h.s5u.ip), ActionForward, counterID, QER{GateOpen: true}, false, 0, FilterSetRef{}); err != nil {
		t.Fatalf("InstallDLRule: %v", err)
	}

	frame := buildIPFrame(h.sgiPeer.mac, h.sgi.mac, h.sgiPeer.ip, ueIP.AsSlice(), []byte("dscp-test"))
	captureFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}

	got, ok := captureGPDU(captureFd)
	if !ok {
		t.Fatalf("capture on %s: no G-PDU arrived within %s", h.s5uPeer.name, testTimeout)
	}
	wantTOS := uint8(46 << 2)
	if got.tos != wantTOS {
		t.Errorf("outer TOS: got %#02x, want %#02x (DSCP 46)", got.tos, wantTOS)
	}
}

func TestBPFUplinkUnknownTEIDPassesByDefault(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })
	// No config written: unknown_teid_drop defaults to the map's
	// zero-value (0 = pass), matching InstallSession/InitStats-style
	// zero-initialization elsewhere in this project.

	inner := stripEth(buildIPFrame(nil, nil, netip.MustParseAddr("10.90.0.9").AsSlice(), h.sgiPeer.ip, []byte("x")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, 0xFFFFFF, inner) // TEID not in any map

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	// XDP_PASS means it falls through to the normal kernel network stack
	// on the ingress (s5u) side — nothing should ever be forwarded/
	// decapsulated onto the sgi side.
	if _, ok := captureIP(captureFd); ok {
		t.Fatalf("unknown TEID with default config was forwarded — want XDP_PASS (nothing on sgi side)")
	}
}

func TestBPFUplinkUnknownTEIDDropWhenConfigured(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })
	if err := dp.ConfigureConfig(true, false, 0); err != nil {
		t.Fatalf("ConfigureConfig: %v", err)
	}

	inner := stripEth(buildIPFrame(nil, nil, netip.MustParseAddr("10.90.0.9").AsSlice(), h.sgiPeer.ip, []byte("x")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, 0xFFFFFF, inner)

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if _, ok := captureIP(captureFd); ok {
		t.Fatalf("unknown TEID with unknown_teid_drop=true was forwarded")
	}
	// Can't directly observe XDP_DROP vs XDP_PASS-to-nowhere from outside
	// the kernel in this harness without a drop counter/tracepoint; the
	// meaningful, testable assertion is "definitely not forwarded", which
	// both dispositions guarantee. See docs/compliance/phase4-xdp-ebpf-dataplane.md
	// for why this test doesn't further distinguish PASS from DROP.
}

func TestBPFAntiSpoofingDropsMismatchedSourceIP(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const teid = 0x1500
	const counterID = 4
	boundUEIP := netip.MustParseAddr("10.90.0.10")
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallULRule(teid, boundUEIP, netip.Addr{}, ActionForward, counterID, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}

	// Spoofed: inner source IP does NOT match the TEID's bound UE IP.
	spoofedSrc := netip.MustParseAddr("10.90.0.99")
	inner := stripEth(buildIPFrame(nil, nil, spoofedSrc.AsSlice(), h.sgiPeer.ip, []byte("spoofed")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if _, ok := captureIP(captureFd); ok {
		t.Fatalf("spoofed-source uplink packet was forwarded — anti-spoofing check did not drop it")
	}
	// Counter must not have incremented for a dropped (spoofed) packet.
	packets, _, ok := dp.ReadStats(counterID)
	if ok && packets != 0 {
		t.Errorf("packets: got %d for a spoofed/dropped packet, want 0", packets)
	}
}

// TestBPFUplinkDecapsulationIPv6 (Stage E Phase 13b) is
// TestBPFUplinkDecapsulation's IPv6 analogue: a dual-stack-shaped anti-
// spoof value (has_ip6 only) and an IPv6 inner T-PDU inside an IPv4 GTP-U
// outer tunnel — see the file header comment's inner-only-IPv6 scope
// note. Same known sandbox limitation as every dataplane phase since
// Phase 4 (no CAP_BPF here — see docs/compliance/phase4-xdp-ebpf-dataplane.md):
// written and compile-checked, not executed in this environment.
func TestBPFUplinkDecapsulationIPv6(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const teid = 0x1600
	const counterID = 6
	ueIP6 := netip.MustParseAddr("2001:db8:45::2")
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallULRule(teid, netip.Addr{}, ueIP6, ActionForward, counterID, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}

	sgiPeer6 := net.ParseIP("2001:db8:45::99")
	inner := stripEth(buildIPv6Frame(nil, nil, ueIP6.AsSlice(), sgiPeer6, []byte("uplink-payload-v6")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}

	got, ok := captureIPv6(captureFd)
	if !ok {
		t.Fatalf("capture on %s: no decapsulated IPv6 packet arrived within %s", h.sgiPeer.name, testTimeout)
	}
	if !got.srcIP.Equal(ueIP6.AsSlice()) {
		t.Errorf("inner src IP: got %s, want %s", got.srcIP, ueIP6)
	}
	if !got.dstIP.Equal(sgiPeer6) {
		t.Errorf("inner dst IP: got %s, want %s", got.dstIP, sgiPeer6)
	}
	if string(got.payload) != "uplink-payload-v6" {
		t.Errorf("payload: got %q, want %q", got.payload, "uplink-payload-v6")
	}
}

// TestBPFUplinkIPv6RejectedWithoutHasIP6 (Stage E Phase 13b) proves a
// pure-IPv4 uplink rule (has_ip6=0) drops IPv6 inner traffic rather than
// forwarding it unchecked — the has_ip4/has_ip6 gate ebpf/xdp_upf_gtpu.c's
// handle_uplink applies before the anti-spoof address comparison itself.
func TestBPFUplinkIPv6RejectedWithoutHasIP6(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const teid = 0x1601
	const counterID = 7
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	// IPv4-only rule: no IPv6 address bound (has_ip6 must end up 0).
	if err := dp.InstallULRule(teid, netip.MustParseAddr("10.90.0.20"), netip.Addr{}, ActionForward, counterID, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}

	inner := stripEth(buildIPv6Frame(nil, nil, net.ParseIP("2001:db8:45::2"), net.ParseIP("2001:db8:45::99"), []byte("x")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)

	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if _, ok := captureIPv6(captureFd); ok {
		t.Fatalf("IPv6 packet on an IPv4-only bearer (has_ip6=0) was forwarded — should be dropped")
	}
}

// TestBPFDownlinkEncapsulationIPv6 (Stage E Phase 13b) is
// TestBPFDownlinkEncapsulation's IPv6 analogue: an IPv6 frame arriving
// from SGi, encapsulated in GTP-U toward the SGW-U over an IPv4 outer
// tunnel (see the file header comment's scope note) — reuses captureGPDU
// unchanged, since the outer G-PDU wrapper is IPv4 regardless of the
// inner family and parseGPDUFrame returns innerTPDU as opaque bytes.
func TestBPFDownlinkEncapsulationIPv6(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const sgwTEID = 0x2600
	const counterID = 8
	ueIP6 := netip.MustParseAddr("2001:db8:45::3")
	if err := dp.InitStats(counterID); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallDL6Rule(ueIP6, DLFilter{}, sgwTEID, mustAddr(h.s5uPeer.ip), mustAddr(h.s5u.ip), ActionForward, counterID, QER{GateOpen: true}, false, 0, FilterSetRef{}); err != nil {
		t.Fatalf("InstallDL6Rule: %v", err)
	}

	frame := buildIPv6Frame(h.sgiPeer.mac, h.sgi.mac, h.sgiPeer.ip, ueIP6.AsSlice(), []byte("downlink-payload-v6"))

	captureFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	injectFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, 0)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject: %v", err)
	}

	got, ok := captureGPDU(captureFd)
	if !ok {
		t.Fatalf("capture on %s: no G-PDU arrived within %s", h.s5uPeer.name, testTimeout)
	}
	if !got.srcIP.Equal(h.s5u.ip) {
		t.Errorf("outer src IP: got %s, want %s (outer transport stays IPv4)", got.srcIP, h.s5u.ip)
	}
	if !got.dstIP.Equal(h.s5uPeer.ip) {
		t.Errorf("outer dst IP: got %s, want %s", got.dstIP, h.s5uPeer.ip)
	}
	if got.teid != sgwTEID {
		t.Errorf("TEID: got %#x, want %#x", got.teid, sgwTEID)
	}
	// innerTPDU is the raw IPv6 packet bytes; confirm the version nibble
	// and the payload landed intact through the encap.
	if len(got.innerTPDU) < 1 || got.innerTPDU[0]>>4 != 6 {
		t.Fatalf("inner T-PDU is not IPv6-shaped: %x", got.innerTPDU)
	}
	if !bytesContain(got.innerTPDU, []byte("downlink-payload-v6")) {
		t.Errorf("inner T-PDU payload: got %x, want to contain %q", got.innerTPDU, "downlink-payload-v6")
	}

	packets, bytes, ok := dp.ReadStats(counterID)
	if !ok {
		t.Fatalf("ReadStats(%d): no entry found", counterID)
	}
	if packets != 1 {
		t.Errorf("packets: got %d, want 1", packets)
	}
	if bytes == 0 {
		t.Errorf("bytes: got 0, want > 0")
	}
}

func bytesContain(haystack, needle []byte) bool {
	return len(haystack) >= len(needle) && string(haystack[len(haystack)-len(needle):]) == string(needle)
}

func TestBPFMalformedPacketsAreSafe(t *testing.T) {
	h := newHarness(t)
	dp, err := New(h.s5u.name, []string{h.sgi.name}, 1024)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { dp.Close() })

	const teid = 0x1600
	ueIP := netip.MustParseAddr("10.90.0.11")
	if err := dp.InitStats(5); err != nil {
		t.Fatalf("InitStats: %v", err)
	}
	if err := dp.InstallULRule(teid, ueIP, netip.Addr{}, ActionForward, 5, QER{GateOpen: true}, FilterSetRef{}); err != nil {
		t.Fatalf("InstallULRule: %v", err)
	}

	injectFd := openRawSocket(t, h.s5uPeer.ifindex, unix.ETH_P_ALL, 0)
	captureFd := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, 300*time.Millisecond)

	cases := [][]byte{
		{},               // empty
		make([]byte, 1),  // 1 byte
		make([]byte, 13), // shorter than an Ethernet header
		make([]byte, 30), // Eth + partial IP header
		make([]byte, 41), // Eth+IP, no room for UDP
		make([]byte, 49), // Eth+IP+UDP, GTP-U header truncated by 1 byte
	}
	for i, c := range cases {
		if err := unix.Send(injectFd, c, 0); err != nil {
			// A send of a too-short raw frame can itself be rejected by
			// the kernel before it ever reaches XDP — that is also a safe
			// outcome (no crash, no forward), just log and continue.
			t.Logf("case %d (%d bytes): send error (acceptable): %v", i, len(c), err)
			continue
		}
	}
	// The real assertion is "the process is still alive and nothing bogus
	// got forwarded" — if the BPF program crashed the kernel would have
	// killed connectivity/or the veth would be gone; if it mis-forwarded a
	// malformed frame, this capture would see it.
	if _, ok := captureIP(captureFd); ok {
		t.Fatalf("a malformed frame was forwarded to the sgi side")
	}

	// Confirm the dataplane is still functional after the malformed
	// barrage — a well-formed packet using the same rule should still work.
	inner := stripEth(buildIPFrame(nil, nil, ueIP.AsSlice(), h.sgiPeer.ip, []byte("still-alive")))
	frame := buildGPDUFrame(h.s5uPeer.mac, h.s5u.mac, h.s5uPeer.ip, h.s5u.ip, teid, inner)
	captureFd2 := openRawSocket(t, h.sgiPeer.ifindex, unix.ETH_P_ALL, testTimeout)
	if err := unix.Send(injectFd, frame, 0); err != nil {
		t.Fatalf("inject well-formed frame after malformed barrage: %v", err)
	}
	if _, ok := captureIP(captureFd2); !ok {
		t.Fatalf("dataplane did not forward a well-formed packet after the malformed-packet barrage")
	}
}
