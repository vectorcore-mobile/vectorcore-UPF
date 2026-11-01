//go:build linux

package bpf

// Runtime test harness: creates an isolated network namespace with two veth
// pairs simulating the S5/S8-U (toward SGW-U) and SGi (toward core/
// Internet) links, attaches the real compiled xdp_upf_gtpu BPF object to
// the UPF-facing end of each, and provides raw AF_PACKET injection/capture
// helpers so tests drive actual kernel BPF execution — not just the Go-side
// compiler. Adapted from vectorcore-sgw's internal/dataplane/bpf harness
// (same proven veth/netns/sysctl/neighbor pattern); this project has no
// existing userspace GTP-U library to borrow encode/decode from (unlike
// vectorcore-sgw's internal/sgwu/gtpu), so the GTP-U framing helpers below
// are written directly against this phase's own spec extraction
// (docs/compliance/phase4-xdp-ebpf-dataplane.md), not copied.
//
// These tests require CAP_NET_ADMIN/CAP_BPF (root) to create netns/veth and
// attach XDP-BPF programs; they skip themselves when not available.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const testTimeout = 2 * time.Second

var (
	bpfAvailOnce sync.Once
	bpfAvailErr  error
)

// requireRoot skips unless both (a) this process is UID 0 and (b) the
// kernel actually permits creating a BPF map for it. (b) is not implied by
// (a): in an unprivileged user-namespaced container (e.g. an unprivileged
// LXC container — confirmed present in this project's own sandbox via
// systemd-detect-virt=lxc and a non-identity /proc/self/uid_map), "root"
// inside the container has a full-looking capability set as reported by
// capsh/cat /proc/self/status, but the real kernel evaluates CAP_BPF/
// CAP_SYS_ADMIN against the *initial* user namespace for the bpf()
// syscall — so BPF_MAP_CREATE fails with EPERM unconditionally regardless
// of in-container capabilities. netns/veth creation (CAP_NET_ADMIN) is
// namespaced differently and works fine in that same environment — do not
// assume BPF works just because netns/veth setup succeeded. See
// docs/compliance/phase4-xdp-ebpf-dataplane.md for the full diagnosis.
func requireRoot(t testing.TB) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("runtime BPF test requires root (CAP_NET_ADMIN/CAP_BPF) to create netns/veth and attach XDP-BPF")
	}
	bpfAvailOnce.Do(func() {
		m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
		if err == nil {
			m.Close()
		}
		bpfAvailErr = err
	})
	if bpfAvailErr != nil {
		t.Skipf("runtime BPF test requires real BPF_MAP_CREATE permission, which this environment denies even as UID 0 (likely an unprivileged user-namespaced container): %v", bpfAvailErr)
	}
}

type linkPair struct {
	name    string
	ip      net.IP
	ifindex int
	mac     net.HardwareAddr
}

// harness owns an isolated network namespace containing two veth pairs:
//
//	s5u <-> s5uPeer  (simulates the S5/S8-U link; BPF attaches to s5u)
//	sgi <-> sgiPeer  (simulates the SGi link; BPF attaches to sgi)
//
// s5uPeer simulates the SGW-U; sgiPeer simulates the next hop toward the
// core/Internet. The test injects/captures raw frames on those peer ends.
type harness struct {
	origNS netns.NsHandle
	ns     netns.NsHandle

	s5u, s5uPeer linkPair
	sgi, sgiPeer linkPair
}

func newHarness(t testing.TB) *harness {
	t.Helper()
	requireRoot(t)

	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("harness: netns.Get origin: %v", err)
	}

	ns, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("harness: netns.New: %v", err)
	}

	h := &harness{origNS: orig, ns: ns}
	t.Cleanup(func() {
		_ = h.ns.Close()
		_ = netns.Set(h.origNS)
		_ = h.origNS.Close()
		runtime.UnlockOSThread()
	})

	// A freshly created netns has "lo" administratively down; local
	// delivery inside the namespace does not work correctly until it is
	// brought up (see vectorcore-sgw's harness for the same finding).
	loLink, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("harness: LinkByName lo: %v", err)
	}
	if err := netlink.LinkSetUp(loLink); err != nil {
		t.Fatalf("harness: LinkSetUp lo: %v", err)
	}

	suffix := fmt.Sprintf("%d", os.Getpid()%10000)
	h.s5u, h.s5uPeer = mustVethPair(t, "s5u"+suffix, "s5up"+suffix,
		mustIPNet("10.82.1.1/24"), mustIPNet("10.82.1.2/24"))
	h.sgi, h.sgiPeer = mustVethPair(t, "sgi"+suffix, "sgip"+suffix,
		mustIPNet("10.82.2.1/24"), mustIPNet("10.82.2.2/24"))

	// Both ends of each simulated link are local addresses of the same
	// namespace; net.ipv4.conf.*.accept_local (default 0) would otherwise
	// silently discard traffic whose source is itself local when it
	// arrives on a different interface (same finding as vectorcore-sgw's
	// harness — reproduced independently here, not assumed).
	for _, dev := range []string{"all", h.s5u.name, h.s5uPeer.name, h.sgi.name, h.sgiPeer.name} {
		mustSysctl(t, fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/accept_local", dev), "1")
	}

	// Static neighbor entries so bpf_fib_lookup's returned MACs are for a
	// real, resolvable neighbor rather than requiring async ARP.
	mustNeigh(t, h.s5u.ifindex, h.s5uPeer.ip, h.s5uPeer.mac)
	mustNeigh(t, h.sgi.ifindex, h.sgiPeer.ip, h.sgiPeer.mac)

	return h
}

func mustIPNet(s string) *net.IPNet {
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	ipnet.IP = ip
	return ipnet
}

func mustVethPair(t testing.TB, name, peerName string, ip, peerIP *net.IPNet) (linkPair, linkPair) {
	t.Helper()
	v := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		PeerName:  peerName,
	}
	if err := netlink.LinkAdd(v); err != nil {
		t.Fatalf("harness: LinkAdd %s/%s: %v", name, peerName, err)
	}

	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("harness: LinkByName %s: %v", name, err)
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatalf("harness: LinkByName %s: %v", peerName, err)
	}

	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ip}); err != nil {
		t.Fatalf("harness: AddrAdd %s: %v", name, err)
	}
	if err := netlink.AddrAdd(peer, &netlink.Addr{IPNet: peerIP}); err != nil {
		t.Fatalf("harness: AddrAdd %s: %v", peerName, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("harness: LinkSetUp %s: %v", name, err)
	}
	if err := netlink.LinkSetUp(peer); err != nil {
		t.Fatalf("harness: LinkSetUp %s: %v", peerName, err)
	}

	return linkPair{name: name, ip: ip.IP, ifindex: link.Attrs().Index, mac: link.Attrs().HardwareAddr},
		linkPair{name: peerName, ip: peerIP.IP, ifindex: peer.Attrs().Index, mac: peer.Attrs().HardwareAddr}
}

func mustSysctl(t testing.TB, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0644); err != nil {
		t.Fatalf("harness: write %s=%s: %v", path, value, err)
	}
}

func mustNeigh(t testing.TB, linkIndex int, ip net.IP, mac net.HardwareAddr) {
	t.Helper()
	n := &netlink.Neigh{
		LinkIndex:    linkIndex,
		Family:       netlink.FAMILY_V4,
		State:        netlink.NUD_PERMANENT,
		IP:           ip,
		HardwareAddr: mac,
	}
	if err := netlink.NeighAdd(n); err != nil {
		t.Fatalf("harness: NeighAdd %s on ifindex %d: %v", ip, linkIndex, err)
	}
}

func htons(v uint16) uint16 { return (v << 8) | (v >> 8) }

func openRawSocket(t testing.TB, ifindex int, proto uint16, timeout time.Duration) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(proto)))
	if err != nil {
		t.Fatalf("harness: socket(AF_PACKET): %v", err)
	}
	sa := &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifindex}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		t.Fatalf("harness: bind ifindex %d: %v", ifindex, err)
	}
	if timeout > 0 {
		tv := unix.NsecToTimeval(timeout.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			unix.Close(fd)
			t.Fatalf("harness: SO_RCVTIMEO: %v", err)
		}
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// buildIPFrame builds a plain Ethernet/IPv4/UDP frame with an arbitrary
// payload — used to simulate (a) the original T-PDU on the uplink capture
// side and (b) a downlink injection from the SGi/core side.
func buildIPFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, payload []byte) []byte {
	return buildIPFrameWithTOS(srcMAC, dstMAC, srcIP, dstIP, 0, payload)
}

func buildIPFrameWithTOS(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, tos uint8, payload []byte) []byte {
	// UDP payload so the "T-PDU" has some recognizable inner structure,
	// though the BPF program under test treats it as opaque bytes.
	udp := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 40000)
	binary.BigEndian.PutUint16(udp[2:4], 9)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	udp = append(udp, payload...)

	ipLen := 20 + len(udp)
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[1] = tos
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = unix.IPPROTO_UDP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))

	eth := make([]byte, 14)
	copy(eth[0:6], dstMAC)
	copy(eth[6:12], srcMAC)
	binary.BigEndian.PutUint16(eth[12:14], unix.ETH_P_IP)

	frame := make([]byte, 0, len(eth)+len(ip)+len(udp))
	frame = append(frame, eth...)
	frame = append(frame, ip...)
	frame = append(frame, udp...)
	return frame
}

// buildIPv6Frame (Stage E Phase 13b) is buildIPFrame's IPv6 analogue —
// used both directly (a plain downlink-side v6 frame arriving from SGi)
// and via stripEth to build a v6 T-PDU for buildGPDUFrame's innerTPDU
// parameter (buildGPDUFrame itself is already inner-family-agnostic — it
// just embeds innerTPDU as opaque bytes after the GTP-U header, matching
// how the real BPF program's outer transport stays IPv4 regardless of
// the inner family — see ebpf/xdp_upf_gtpu.c's file header comment).
func buildIPv6Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, payload []byte) []byte {
	return buildIPv6FrameWithTC(srcMAC, dstMAC, srcIP, dstIP, 0, payload)
}

func buildIPv6FrameWithTC(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, trafficClass uint8, payload []byte) []byte {
	udp := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 40000)
	binary.BigEndian.PutUint16(udp[2:4], 9)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	udp = append(udp, payload...)

	// RFC 8200 §3 fixed 40-byte header: byte0 = version(4)|TC-high(4),
	// byte1 = TC-low(4)|flow-label-high(4).
	ip6 := make([]byte, 40)
	ip6[0] = 0x60 | (trafficClass >> 4)
	ip6[1] = (trafficClass & 0x0F) << 4
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(udp)))
	ip6[6] = unix.IPPROTO_UDP
	ip6[7] = 64 // hop limit
	copy(ip6[8:24], srcIP.To16())
	copy(ip6[24:40], dstIP.To16())

	eth := make([]byte, 14)
	copy(eth[0:6], dstMAC)
	copy(eth[6:12], srcMAC)
	binary.BigEndian.PutUint16(eth[12:14], unix.ETH_P_IPV6)

	frame := make([]byte, 0, len(eth)+len(ip6)+len(udp))
	frame = append(frame, eth...)
	frame = append(frame, ip6...)
	frame = append(frame, udp...)
	return frame
}

// buildGPDUFrame constructs a full Ethernet/IPv4/UDP/GTP-U G-PDU frame
// carrying innerPayload (a plain IPv4/UDP "T-PDU", built with buildIPFrame
// minus its own Ethernet header) as the tunnel payload. GTP-U header wire
// format per TS 29.281 §5.1 Figure 5.1-1 (see
// docs/compliance/phase4-xdp-ebpf-dataplane.md for the quoted extract):
// flags=0x30 (version=1, PT=1, E/S/PN=0), message_type=255 (G-PDU).
func buildGPDUFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, teid uint32, innerTPDU []byte) []byte {
	return buildGPDUFrameWithTOS(srcMAC, dstMAC, srcIP, dstIP, 0, teid, innerTPDU)
}

func buildGPDUFrameWithTOS(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, tos uint8, teid uint32, innerTPDU []byte) []byte {
	return buildGPDUFrameWithOptional(srcMAC, dstMAC, srcIP, dstIP, tos, 0, teid, nil, innerTPDU)
}

// buildGPDUFrameWithOptional is buildGPDUFrameWithTOS with the S/PN/E
// flags in flags (octet 1 bits 3-1, TS 29.281 §5.1 Figure 5.1-1) and
// optional = octets 9-12 plus any extension headers (audit H-5). The
// Length field counts them (§5.1: "The Sequence Number, the N-PDU Number
// or any Extension headers shall be considered to be part of the
// payload").
func buildGPDUFrameWithOptional(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, tos, flags uint8, teid uint32, optional, innerTPDU []byte) []byte {
	gtp := make([]byte, 8, 8+len(optional))
	gtp[0] = 0x30 | flags // version=1<<5(0x20) | PT=1<<4(0x10) | E/S/PN
	gtp[1] = 255          // GTPU_G_PDU
	binary.BigEndian.PutUint16(gtp[2:4], uint16(len(optional)+len(innerTPDU)))
	binary.BigEndian.PutUint32(gtp[4:8], teid)
	gtp = append(gtp, optional...)

	udpPayload := append(append([]byte{}, gtp...), innerTPDU...)
	udpLen := 8 + len(udpPayload)
	udp := make([]byte, 8, 8+len(udpPayload))
	binary.BigEndian.PutUint16(udp[0:2], 2152)
	binary.BigEndian.PutUint16(udp[2:4], 2152)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	udp = append(udp, udpPayload...)

	ipLen := 20 + len(udp)
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[1] = tos
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = unix.IPPROTO_UDP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))

	eth := make([]byte, 14)
	copy(eth[0:6], dstMAC)
	copy(eth[6:12], srcMAC)
	binary.BigEndian.PutUint16(eth[12:14], unix.ETH_P_IP)

	frame := make([]byte, 0, len(eth)+len(ip)+len(udp))
	frame = append(frame, eth...)
	frame = append(frame, ip...)
	frame = append(frame, udp...)
	return frame
}

type parsedIPFrame struct {
	srcIP, dstIP net.IP
	tos          uint8
	payload      []byte
	raw          []byte
}

// captureIP reads frames from fd until one parses as a plain (non-GTP-U)
// IPv4/UDP frame, or times out.
func captureIP(fd int) (parsedIPFrame, bool) {
	buf := make([]byte, 2048)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return parsedIPFrame{}, false
		}
		if pf, ok := parseIPFrame(buf[:n]); ok {
			pf.raw = append([]byte{}, buf[:n]...)
			return pf, true
		}
	}
}

func parseIPFrame(b []byte) (parsedIPFrame, bool) {
	const ethLen = 14
	if len(b) < ethLen+20+8 {
		return parsedIPFrame{}, false
	}
	if binary.BigEndian.Uint16(b[12:14]) != unix.ETH_P_IP {
		return parsedIPFrame{}, false
	}
	ipStart := ethLen
	if b[ipStart]>>4 != 4 {
		return parsedIPFrame{}, false
	}
	ihl := int(b[ipStart]&0x0F) * 4
	udpStart := ipStart + ihl
	if udpStart+8 > len(b) {
		return parsedIPFrame{}, false
	}
	if b[ipStart+9] != unix.IPPROTO_UDP {
		return parsedIPFrame{}, false
	}
	// Exclude GTP-U (dest port 2152) frames from this parser so uplink
	// captures on the SGi side (expecting a decapsulated plain packet)
	// don't accidentally "succeed" on a mis-forwarded, still-encapsulated
	// G-PDU.
	if binary.BigEndian.Uint16(b[udpStart+2:udpStart+4]) == 2152 {
		return parsedIPFrame{}, false
	}
	return parsedIPFrame{
		srcIP:   net.IP(append([]byte{}, b[ipStart+12:ipStart+16]...)),
		dstIP:   net.IP(append([]byte{}, b[ipStart+16:ipStart+20]...)),
		tos:     b[ipStart+1],
		payload: append([]byte{}, b[udpStart+8:]...),
	}, true
}

// captureIPv6 is captureIP's IPv6 analogue (Stage E Phase 13b) — reads
// frames from fd until one parses as a plain (non-GTP-U) IPv6/UDP frame,
// or times out.
func captureIPv6(fd int) (parsedIPFrame, bool) {
	buf := make([]byte, 2048)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return parsedIPFrame{}, false
		}
		if pf, ok := parseIPv6Frame(buf[:n]); ok {
			pf.raw = append([]byte{}, buf[:n]...)
			return pf, true
		}
	}
}

func parseIPv6Frame(b []byte) (parsedIPFrame, bool) {
	const ethLen = 14
	const ip6Len = 40
	if len(b) < ethLen+ip6Len+8 {
		return parsedIPFrame{}, false
	}
	if binary.BigEndian.Uint16(b[12:14]) != unix.ETH_P_IPV6 {
		return parsedIPFrame{}, false
	}
	ipStart := ethLen
	if b[ipStart]>>4 != 6 {
		return parsedIPFrame{}, false
	}
	udpStart := ipStart + ip6Len // fixed header, no extension headers in this harness
	if udpStart+8 > len(b) {
		return parsedIPFrame{}, false
	}
	if b[ipStart+6] != unix.IPPROTO_UDP {
		return parsedIPFrame{}, false
	}
	// Traffic Class reassembly per RFC 8200 §3 — see apply_dscp_v6's
	// mirror-image comment in ebpf/xdp_upf_gtpu.c.
	tc := (b[ipStart] << 4) | (b[ipStart+1] >> 4)
	return parsedIPFrame{
		srcIP:   net.IP(append([]byte{}, b[ipStart+8:ipStart+24]...)),
		dstIP:   net.IP(append([]byte{}, b[ipStart+24:ipStart+40]...)),
		tos:     tc,
		payload: append([]byte{}, b[udpStart+8:]...),
	}, true
}

type parsedGPDUFrame struct {
	srcIP, dstIP net.IP
	teid         uint32
	tos          uint8
	innerTPDU    []byte
	raw          []byte
}

func captureGPDU(fd int) (parsedGPDUFrame, bool) {
	buf := make([]byte, 2048)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return parsedGPDUFrame{}, false
		}
		if pf, ok := parseGPDUFrame(buf[:n]); ok {
			pf.raw = append([]byte{}, buf[:n]...)
			return pf, true
		}
	}
}

func parseGPDUFrame(b []byte) (parsedGPDUFrame, bool) {
	const ethLen = 14
	if len(b) < ethLen+20+8+8 {
		return parsedGPDUFrame{}, false
	}
	if binary.BigEndian.Uint16(b[12:14]) != unix.ETH_P_IP {
		return parsedGPDUFrame{}, false
	}
	ipStart := ethLen
	if b[ipStart]>>4 != 4 {
		return parsedGPDUFrame{}, false
	}
	ihl := int(b[ipStart]&0x0F) * 4
	udpStart := ipStart + ihl
	gtpStart := udpStart + 8
	if gtpStart+8 > len(b) {
		return parsedGPDUFrame{}, false
	}
	if b[ipStart+9] != unix.IPPROTO_UDP {
		return parsedGPDUFrame{}, false
	}
	if binary.BigEndian.Uint16(b[udpStart+2:udpStart+4]) != 2152 {
		return parsedGPDUFrame{}, false
	}
	if b[gtpStart]&0xF0 != 0x30&0xF0 { // version/PT check, spare bit ignored
		return parsedGPDUFrame{}, false
	}
	if b[gtpStart+1] != 255 {
		return parsedGPDUFrame{}, false
	}
	msgLen := binary.BigEndian.Uint16(b[gtpStart+2 : gtpStart+4])
	teid := binary.BigEndian.Uint32(b[gtpStart+4 : gtpStart+8])
	innerStart := gtpStart + 8
	innerEnd := innerStart + int(msgLen)
	if innerEnd > len(b) {
		innerEnd = len(b)
	}
	return parsedGPDUFrame{
		srcIP:     net.IP(append([]byte{}, b[ipStart+12:ipStart+16]...)),
		dstIP:     net.IP(append([]byte{}, b[ipStart+16:ipStart+20]...)),
		tos:       b[ipStart+1],
		teid:      teid,
		innerTPDU: append([]byte{}, b[innerStart:innerEnd]...),
	}, true
}
