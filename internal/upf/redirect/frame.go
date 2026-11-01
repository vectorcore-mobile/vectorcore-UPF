package redirect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Frame layout constants. GTP-U values from TS 29.281 Rel-15 §5.1 and
// §5.2.1 as quoted in ebpf/headers/gtpu.h (version 1, PT 1, G-PDU 255,
// port 2152, the 4 optional octets present when any of E/S/PN is set,
// extension header length in 4-octet units with the next type in its
// last octet). IP/UDP/TCP from RFC 791, 768, 8200 and 9293.
const (
	ethHeaderLen  = 14
	etherTypeIPv4 = 0x0800
	ipv6HeaderLen = 40
	udpHeaderLen  = 8
	gtpHeaderLen  = 8
	gtpUDPPort    = 2152
	gtpGPDU       = 0xFF
	gtpFlagsV1PT  = 0x30 // version 1, PT=1, no optional fields
	gtpFlagE      = 0x04
	gtpFlagS      = 0x02
	gtpFlagPN     = 0x01
	protoTCP      = 6
	protoUDP      = 17
)

// frame is a parsed uplink G-PDU carrying TCP.
type frame struct {
	ethDst, ethSrc     [6]byte
	outerSrc, outerDst netip.Addr
	teid               uint32
	innerV6            bool
	innerSrc, innerDst netip.Addr
	sport, dport       uint16
	seq, ack           uint32
	flags              uint8
	payload            []byte
}

// parseFrame parses raw as Ethernet / IPv4 / UDP 2152 / GTP-U G-PDU /
// IPv4 or IPv6 / TCP. Untrusted input: every offset is bounds-checked.
func parseFrame(raw []byte) (*frame, error) {
	f := &frame{}
	if len(raw) < ethHeaderLen+20 {
		return nil, fmt.Errorf("frame too short: %d", len(raw))
	}
	copy(f.ethDst[:], raw[0:6])
	copy(f.ethSrc[:], raw[6:12])
	if binary.BigEndian.Uint16(raw[12:14]) != etherTypeIPv4 {
		return nil, fmt.Errorf("outer frame is not IPv4")
	}
	ip := raw[ethHeaderLen:]
	ihl := int(ip[0]&0x0F) * 4
	if ip[0]>>4 != 4 || ihl < 20 || len(ip) < ihl+udpHeaderLen || ip[9] != protoUDP {
		return nil, fmt.Errorf("outer header is not IPv4/UDP")
	}
	f.outerSrc = netip.AddrFrom4([4]byte(ip[12:16]))
	f.outerDst = netip.AddrFrom4([4]byte(ip[16:20]))
	udp := ip[ihl:]
	if binary.BigEndian.Uint16(udp[2:4]) != gtpUDPPort {
		return nil, fmt.Errorf("not GTP-U")
	}
	g := udp[udpHeaderLen:]
	if len(g) < gtpHeaderLen || g[0]&0xF0 != gtpFlagsV1PT || g[1] != gtpGPDU {
		return nil, fmt.Errorf("not a GTP-U G-PDU")
	}
	f.teid = binary.BigEndian.Uint32(g[4:8])
	off := gtpHeaderLen
	if g[0]&(gtpFlagE|gtpFlagS|gtpFlagPN) != 0 {
		if len(g) < gtpHeaderLen+4 {
			return nil, fmt.Errorf("GTP-U optional fields truncated")
		}
		off += 4
		next := g[gtpHeaderLen+3]
		if g[0]&gtpFlagE == 0 {
			next = 0
		}
		for next != 0 {
			if off >= len(g) || g[off] == 0 {
				return nil, fmt.Errorf("GTP-U extension header malformed")
			}
			n := int(g[off]) * 4
			if off+n > len(g) {
				return nil, fmt.Errorf("GTP-U extension header truncated")
			}
			next = g[off+n-1]
			off += n
		}
	}
	inner := g[off:]
	var tcp []byte
	switch {
	case len(inner) >= 20 && inner[0]>>4 == 4:
		ihl := int(inner[0]&0x0F) * 4
		total := int(binary.BigEndian.Uint16(inner[2:4]))
		if ihl < 20 || total < ihl || total > len(inner) || inner[9] != protoTCP {
			return nil, fmt.Errorf("inner IPv4 is not TCP")
		}
		if binary.BigEndian.Uint16(inner[6:8])&0x1FFF != 0 {
			return nil, fmt.Errorf("inner IPv4 non-first fragment")
		}
		f.innerSrc = netip.AddrFrom4([4]byte(inner[12:16]))
		f.innerDst = netip.AddrFrom4([4]byte(inner[16:20]))
		tcp = inner[ihl:total]
	case len(inner) >= ipv6HeaderLen && inner[0]>>4 == 6:
		pl := int(binary.BigEndian.Uint16(inner[4:6]))
		if inner[6] != protoTCP || ipv6HeaderLen+pl > len(inner) {
			return nil, fmt.Errorf("inner IPv6 is not TCP")
		}
		f.innerV6 = true
		f.innerSrc = netip.AddrFrom16([16]byte(inner[8:24]))
		f.innerDst = netip.AddrFrom16([16]byte(inner[24:40]))
		tcp = inner[ipv6HeaderLen : ipv6HeaderLen+pl]
	default:
		return nil, fmt.Errorf("inner packet is not IPv4 or IPv6")
	}
	if len(tcp) < 20 {
		return nil, fmt.Errorf("TCP header truncated")
	}
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || doff > len(tcp) {
		return nil, fmt.Errorf("TCP data offset %d invalid", doff)
	}
	f.sport = binary.BigEndian.Uint16(tcp[0:2])
	f.dport = binary.BigEndian.Uint16(tcp[2:4])
	f.seq = binary.BigEndian.Uint32(tcp[4:8])
	f.ack = binary.BigEndian.Uint32(tcp[8:12])
	f.flags = tcp[13] & 0x3F
	f.payload = tcp[doff:]
	return f, nil
}

// tcpSegment is the segment to send back.
type tcpSegment struct {
	seq, ack uint32
	flags    uint8
	mss      uint16 // 0: no MSS option
	payload  []byte
}

// buildFrame builds the downlink answer to in: Ethernet with in's
// addresses swapped, outer IPv4 from the address in arrived on to the
// session's downlink peer, UDP 2152, a GTP-U G-PDU with the peer's TEID,
// and the inner IP/TCP segment from the server in addressed to the UE.
func buildFrame(in *frame, t Target, seg tcpSegment) ([]byte, error) {
	if !t.PeerIPv4.Is4() || !in.outerDst.Is4() {
		return nil, fmt.Errorf("downlink GTP-U peer %s is not IPv4", t.PeerIPv4)
	}
	tcpLen := 20
	if seg.mss != 0 {
		tcpLen += 4
	}
	tcp := make([]byte, tcpLen, tcpLen+len(seg.payload))
	binary.BigEndian.PutUint16(tcp[0:2], in.dport)
	binary.BigEndian.PutUint16(tcp[2:4], in.sport)
	binary.BigEndian.PutUint32(tcp[4:8], seg.seq)
	binary.BigEndian.PutUint32(tcp[8:12], seg.ack)
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = seg.flags
	binary.BigEndian.PutUint16(tcp[14:16], 0xFFFF) // window
	if seg.mss != 0 {
		// RFC 9293 §3.2: Maximum Segment Size option, kind 2, length 4.
		tcp[20], tcp[21] = 2, 4
		binary.BigEndian.PutUint16(tcp[22:24], seg.mss)
	}
	tcp = append(tcp, seg.payload...)

	var inner []byte
	if in.innerV6 {
		inner = make([]byte, ipv6HeaderLen, ipv6HeaderLen+len(tcp))
		inner[0] = 0x60
		binary.BigEndian.PutUint16(inner[4:6], uint16(len(tcp)))
		inner[6], inner[7] = protoTCP, 64
		src, dst := in.innerDst.As16(), in.innerSrc.As16()
		copy(inner[8:24], src[:])
		copy(inner[24:40], dst[:])
		binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo6(src, dst, uint32(len(tcp))), tcp))
	} else {
		inner = make([]byte, 20, 20+len(tcp))
		inner[0] = 0x45
		binary.BigEndian.PutUint16(inner[2:4], uint16(20+len(tcp)))
		inner[8], inner[9] = 64, protoTCP
		src, dst := in.innerDst.As4(), in.innerSrc.As4()
		copy(inner[12:16], src[:])
		copy(inner[16:20], dst[:])
		binary.BigEndian.PutUint16(inner[10:12], checksum(0, inner))
		binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo4(src, dst, uint16(len(tcp))), tcp))
	}
	inner = append(inner, tcp...)

	out := make([]byte, ethHeaderLen+20+udpHeaderLen+gtpHeaderLen, ethHeaderLen+20+udpHeaderLen+gtpHeaderLen+len(inner))
	copy(out[0:6], in.ethSrc[:])
	copy(out[6:12], in.ethDst[:])
	binary.BigEndian.PutUint16(out[12:14], etherTypeIPv4)
	ip := out[ethHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+udpHeaderLen+gtpHeaderLen+len(inner)))
	ip[8], ip[9] = 64, protoUDP
	src, dst := in.outerDst.As4(), t.PeerIPv4.As4()
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(0, ip[:20]))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], gtpUDPPort)
	binary.BigEndian.PutUint16(udp[2:4], gtpUDPPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpHeaderLen+gtpHeaderLen+len(inner)))
	// UDP checksum 0: "transmitted all zero ... the transmitter generated
	// no checksum" (RFC 768), as the XDP downlink encapsulation sends.
	g := udp[udpHeaderLen:]
	g[0], g[1] = gtpFlagsV1PT, gtpGPDU
	binary.BigEndian.PutUint16(g[2:4], uint16(len(inner)))
	binary.BigEndian.PutUint32(g[4:8], t.PeerTEID)
	return append(out, inner...), nil
}

// checksum is the RFC 1071 Internet checksum over data, starting from a
// partial (pseudo-header) sum.
func checksum(partial uint32, data []byte) uint16 {
	sum := partial
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xFFFF + sum>>16
	}
	return ^uint16(sum)
}

// pseudo4/pseudo6 are the TCP pseudo-header sums (RFC 9293 §3.1, RFC
// 8200 §8.1).
func pseudo4(src, dst [4]byte, length uint16) uint32 {
	return uint32(binary.BigEndian.Uint16(src[0:])) + uint32(binary.BigEndian.Uint16(src[2:])) +
		uint32(binary.BigEndian.Uint16(dst[0:])) + uint32(binary.BigEndian.Uint16(dst[2:])) +
		protoTCP + uint32(length)
}

func pseudo6(src, dst [16]byte, length uint32) uint32 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i:])) + uint32(binary.BigEndian.Uint16(dst[i:]))
	}
	return sum + length>>16 + length&0xFFFF + protoTCP
}
