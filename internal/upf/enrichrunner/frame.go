package enrichrunner

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Fixed header sizes this fast path assumes — no 802.1Q VLAN tags, no
// IPv4 options (IHL=5), no GTP-U extension headers (E/S/PN flags clear),
// no TCP options beyond the fixed 20-byte header. A frame that doesn't
// match these assumptions is passed through unmodified rather than
// misparsed — see Frame.Enrichable's doc comment.
const (
	ethHeaderLen  = 14
	ipv4HeaderLen = 20 // IHL=5, no options
	ipv6HeaderLen = 40 // RFC 8200 §3, fixed, no extension headers
	udpHeaderLen  = 8
	gtpuHeaderLen = 8 // ebpf/headers/gtpu.h's struct gtpuhdr: flags+type+length+TEID, no extension
	tcpHeaderLen  = 20
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86DD
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	gtpuUDPPort   = 2152 // TS 29.281 §4.4.2.1, same constant this project's XDP program already uses
)

// Frame is a parsed view over a raw redirected Ethernet frame — still
// GTP-U-encapsulated, per ebpf/xdp_upf_gtpu.c's ACTION_ENRICH redirect
// condition (only the still-encapsulated frame, not the decapsulated
// inner packet, reaches this component). All fields are offsets/slices
// into the original backing array; Frame does not copy.
type Frame struct {
	raw []byte

	outerIPv6  bool // false = outer is IPv4 (the only case this project's GTP-U transport uses today, per Stage E Phase 13's own scope note: outer transport stays IPv4)
	outerStart int
	outerLen   int // ipv4HeaderLen or ipv6HeaderLen

	udpStart  int
	gtpuStart int
	teid      uint32

	innerIPv6  bool
	innerStart int
	innerLen   int

	tcpStart int
	tcpLen   int // header-only length (data offset * 4)

	payloadStart int
}

// ParseFrame parses raw as an Ethernet frame per the fixed-header
// assumptions above. It returns (nil, false) — not an error — for
// anything outside this fast path's scope (non-IPv4 outer, non-GTP-U,
// non-TCP inner, GTP-U extension headers present, TCP options present):
// the caller's job on false is to transmit raw unmodified, never to drop
// it, matching this project's fail-open dataplane philosophy (see
// ebpf/xdp_upf_gtpu.c's own "fail safe, never silently forward" comments
// elsewhere in this codebase — here the equivalent is "never silently
// drop what we don't recognize").
func ParseFrame(raw []byte) (*Frame, bool) {
	if len(raw) < ethHeaderLen+ipv4HeaderLen {
		return nil, false
	}
	f := &Frame{raw: raw}
	etherType := binary.BigEndian.Uint16(raw[12:14])
	f.outerStart = ethHeaderLen

	switch etherType {
	case etherTypeIPv4:
		f.outerIPv6 = false
		f.outerLen = ipv4HeaderLen
	default:
		// IPv6 outer transport is out of scope (Stage E Phase 13's own
		// scope note: outer GTP-U transport stays IPv4), and anything
		// else (802.1Q, ARP, etc.) is never ours to touch.
		return nil, false
	}
	if len(raw) < f.outerStart+f.outerLen {
		return nil, false
	}
	ipHdr := raw[f.outerStart : f.outerStart+f.outerLen]
	if ipHdr[0]>>4 != 4 || ipHdr[0]&0x0F != 5 {
		return nil, false // version != 4, or IHL != 5 (options present)
	}
	if ipHdr[9] != ipProtoUDP {
		return nil, false
	}

	f.udpStart = f.outerStart + f.outerLen
	if len(raw) < f.udpStart+udpHeaderLen {
		return nil, false
	}
	if binary.BigEndian.Uint16(raw[f.udpStart+2:f.udpStart+4]) != gtpuUDPPort {
		return nil, false
	}

	f.gtpuStart = f.udpStart + udpHeaderLen
	if len(raw) < f.gtpuStart+gtpuHeaderLen {
		return nil, false
	}
	gtpuFlags := raw[f.gtpuStart]
	if gtpuFlags&0x30 != 0x30 { // version=1, PT=1 — same GTP_VPTMASK/VAL check as the XDP program
		return nil, false
	}
	if gtpuFlags&0x07 != 0 { // E/S/PN flags — extension headers present, out of scope
		return nil, false
	}
	f.teid = binary.BigEndian.Uint32(raw[f.gtpuStart+4 : f.gtpuStart+8])

	f.innerStart = f.gtpuStart + gtpuHeaderLen
	if len(raw) < f.innerStart+ipv4HeaderLen {
		return nil, false
	}
	innerVer := raw[f.innerStart] >> 4
	switch innerVer {
	case 4:
		f.innerIPv6 = false
		f.innerLen = ipv4HeaderLen
		if raw[f.innerStart]&0x0F != 5 {
			return nil, false // inner IPv4 options present
		}
		if len(raw) < f.innerStart+f.innerLen {
			return nil, false
		}
		if raw[f.innerStart+9] != ipProtoTCP {
			return nil, false
		}
	case 6:
		f.innerIPv6 = true
		f.innerLen = ipv6HeaderLen
		if len(raw) < f.innerStart+f.innerLen {
			return nil, false
		}
		if raw[f.innerStart+6] != ipProtoTCP { // Next Header
			return nil, false
		}
	default:
		return nil, false
	}

	f.tcpStart = f.innerStart + f.innerLen
	if len(raw) < f.tcpStart+tcpHeaderLen {
		return nil, false
	}
	dataOffsetWords := raw[f.tcpStart+12] >> 4
	f.tcpLen = int(dataOffsetWords) * 4
	if f.tcpLen != tcpHeaderLen {
		return nil, false // TCP options present — out of scope
	}
	f.payloadStart = f.tcpStart + f.tcpLen
	if f.payloadStart > len(raw) {
		return nil, false
	}
	return f, true
}

// TEID returns the GTP-U TEID this frame's uplink PDR must match.
func (f *Frame) TEID() uint32 { return f.teid }

// DestPort returns the inner TCP destination port.
func (f *Frame) DestPort() uint16 {
	return binary.BigEndian.Uint16(f.raw[f.tcpStart+2 : f.tcpStart+4])
}

// SrcPort returns the inner TCP source port (Stage F Phase 14c) — used to
// recognize a downlink frame (the origin server's response, source port
// 80) the way DestPort recognizes an uplink one (destined to port 80).
func (f *Frame) SrcPort() uint16 {
	return binary.BigEndian.Uint16(f.raw[f.tcpStart : f.tcpStart+2])
}

// Payload returns the TCP payload (the HTTP request bytes, if any).
func (f *Frame) Payload() []byte { return f.raw[f.payloadStart:] }

// FlowKey identifies this frame's inner TCP 4-tuple plus direction
// (uplink: UE is the source) for flow-delta tracking — see flow.go.
func (f *Frame) FlowKey() FlowKey {
	srcPort := binary.BigEndian.Uint16(f.raw[f.tcpStart : f.tcpStart+2])
	dstPort := binary.BigEndian.Uint16(f.raw[f.tcpStart+2 : f.tcpStart+4])
	var src, dst netip.Addr
	if f.innerIPv6 {
		src, _ = netip.AddrFromSlice(f.raw[f.innerStart+8 : f.innerStart+24])
		dst, _ = netip.AddrFromSlice(f.raw[f.innerStart+24 : f.innerStart+40])
	} else {
		src, _ = netip.AddrFromSlice(f.raw[f.innerStart+12 : f.innerStart+16])
		dst, _ = netip.AddrFromSlice(f.raw[f.innerStart+16 : f.innerStart+20])
	}
	return FlowKey{Src: src, SrcPort: srcPort, Dst: dst, DstPort: dstPort}
}

// SeqNum/AckNum/Flags read the inner TCP header's corresponding fields.
func (f *Frame) SeqNum() uint32 { return binary.BigEndian.Uint32(f.raw[f.tcpStart+4 : f.tcpStart+8]) }
func (f *Frame) AckNum() uint32 {
	return binary.BigEndian.Uint32(f.raw[f.tcpStart+8 : f.tcpStart+12])
}
func (f *Frame) Flags() uint8 { return f.raw[f.tcpStart+13] }

const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
)

// AdjustSeq rewrites this frame's TCP sequence number by delta (used on
// uplink segments downstream of an enrichment insertion — see flow.go's
// doc comment for why this is necessary) and recomputes the inner TCP
// checksum. Mutates raw in place.
func (f *Frame) AdjustSeq(delta int32) {
	seq := f.SeqNum()
	binary.BigEndian.PutUint32(f.raw[f.tcpStart+4:f.tcpStart+8], uint32(int32(seq)+delta))
	f.recomputeInnerChecksums()
}

// AdjustAck rewrites this frame's TCP acknowledgment number by delta
// (used on downlink segments acknowledging bytes on a flow with a
// pending enrichment delta) and recomputes the inner TCP checksum.
func (f *Frame) AdjustAck(delta int32) {
	ack := f.AckNum()
	binary.BigEndian.PutUint32(f.raw[f.tcpStart+8:f.tcpStart+12], uint32(int32(ack)+delta))
	f.recomputeInnerChecksums()
}

func (f *Frame) recomputeInnerChecksums() {
	f.raw[f.tcpStart+16] = 0
	f.raw[f.tcpStart+17] = 0
	tcpSeg := f.raw[f.tcpStart:]
	var csum uint16
	if f.innerIPv6 {
		var src, dst [16]byte
		copy(src[:], f.raw[f.innerStart+8:f.innerStart+24])
		copy(dst[:], f.raw[f.innerStart+24:f.innerStart+40])
		csum = foldWith(pseudoHeaderSum6(src, dst, ipProtoTCP, uint32(len(tcpSeg))), tcpSeg)
	} else {
		var src, dst [4]byte
		copy(src[:], f.raw[f.innerStart+12:f.innerStart+16])
		copy(dst[:], f.raw[f.innerStart+16:f.innerStart+20])
		csum = foldWith(pseudoHeaderSum4(src, dst, ipProtoTCP, uint16(len(tcpSeg))), tcpSeg)
		// Inner IPv4 header itself is unmodified by seq/ack rewriting
		// (only the TCP segment inside it changed), so its own header
		// checksum does not need recomputation here.
	}
	binary.BigEndian.PutUint16(f.raw[f.tcpStart+16:f.tcpStart+18], csum)
}

// Rebuild returns a new frame with this frame's TCP payload replaced by
// newPayload, all length fields (inner IPv4 Total Length, GTP-U Message
// Length, outer UDP Length, outer IPv4 Total Length) updated to match,
// and every checksum affected by the length change recomputed (inner
// IPv4 header checksum if the inner packet is IPv4 — RFC 791 §3.1 — inner
// TCP checksum, outer UDP checksum per RFC 768, outer IPv4 header
// checksum). GTP-U itself has no checksum (TS 29.281 §5.1 defines none).
func (f *Frame) Rebuild(newPayload []byte) ([]byte, error) {
	delta := len(newPayload) - len(f.Payload())
	out := make([]byte, len(f.raw)+delta)
	copy(out, f.raw[:f.payloadStart])
	copy(out[f.payloadStart:], newPayload)

	// All header offsets are unchanged from f — only the payload after
	// payloadStart grew — so reuse f's own offsets directly rather than
	// re-parsing out from scratch.
	g := &Frame{raw: out, outerIPv6: f.outerIPv6, outerStart: f.outerStart, outerLen: f.outerLen,
		udpStart: f.udpStart, gtpuStart: f.gtpuStart, teid: f.teid,
		innerIPv6: f.innerIPv6, innerStart: f.innerStart, innerLen: f.innerLen,
		tcpStart: f.tcpStart, tcpLen: f.tcpLen, payloadStart: f.payloadStart}

	// Inner IPv4/IPv6 total length.
	if g.innerIPv6 {
		payloadLen := len(out) - (g.innerStart + ipv6HeaderLen)
		binary.BigEndian.PutUint16(out[g.innerStart+4:g.innerStart+6], uint16(payloadLen))
	} else {
		totalLen := len(out) - g.innerStart
		if totalLen > 0xFFFF {
			return nil, fmt.Errorf("enrichrunner: rebuilt inner IPv4 packet too large (%d bytes)", totalLen)
		}
		binary.BigEndian.PutUint16(out[g.innerStart+2:g.innerStart+4], uint16(totalLen))
		out[g.innerStart+10] = 0
		out[g.innerStart+11] = 0
		csum := internetChecksum(out[g.innerStart : g.innerStart+ipv4HeaderLen])
		binary.BigEndian.PutUint16(out[g.innerStart+10:g.innerStart+12], csum)
	}
	g.recomputeInnerChecksums()

	// GTP-U Message Length: payload length after the mandatory 8-byte
	// header (ebpf/headers/gtpu.h's own comment on struct gtpuhdr).
	gtpuPayloadLen := len(out) - (g.gtpuStart + gtpuHeaderLen)
	if gtpuPayloadLen > 0xFFFF {
		return nil, fmt.Errorf("enrichrunner: rebuilt GTP-U payload too large (%d bytes)", gtpuPayloadLen)
	}
	binary.BigEndian.PutUint16(out[g.gtpuStart+2:g.gtpuStart+4], uint16(gtpuPayloadLen))

	// Outer UDP length + checksum (RFC 768: length covers UDP header +
	// payload; UDP checksum over IPv4 is optional per RFC 768 but this
	// project's own outer GTP-U UDP traffic elsewhere in this codebase
	// always computes it — match that convention rather than zeroing it).
	udpLen := len(out) - g.udpStart
	if udpLen > 0xFFFF {
		return nil, fmt.Errorf("enrichrunner: rebuilt outer UDP segment too large (%d bytes)", udpLen)
	}
	binary.BigEndian.PutUint16(out[g.udpStart+4:g.udpStart+6], uint16(udpLen))
	out[g.udpStart+6] = 0
	out[g.udpStart+7] = 0
	var osrc, odst [4]byte
	copy(osrc[:], out[g.outerStart+12:g.outerStart+16])
	copy(odst[:], out[g.outerStart+16:g.outerStart+20])
	udpSeg := out[g.udpStart:]
	ucsum := foldWith(pseudoHeaderSum4(osrc, odst, ipProtoUDP, uint16(udpLen)), udpSeg)
	if ucsum == 0 {
		ucsum = 0xFFFF // RFC 768: a computed checksum of 0 is transmitted as all-ones
	}
	binary.BigEndian.PutUint16(out[g.udpStart+6:g.udpStart+8], ucsum)

	// Outer IPv4 total length + header checksum.
	outerTotal := len(out) - g.outerStart
	if outerTotal > 0xFFFF {
		return nil, fmt.Errorf("enrichrunner: rebuilt outer IPv4 packet too large (%d bytes)", outerTotal)
	}
	binary.BigEndian.PutUint16(out[g.outerStart+2:g.outerStart+4], uint16(outerTotal))
	out[g.outerStart+10] = 0
	out[g.outerStart+11] = 0
	ocsum := internetChecksum(out[g.outerStart : g.outerStart+ipv4HeaderLen])
	binary.BigEndian.PutUint16(out[g.outerStart+10:g.outerStart+12], ocsum)

	return out, nil
}
