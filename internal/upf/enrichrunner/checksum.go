// Package enrichrunner is the ring-buffer/live-frame-reinjection runtime
// component for header enrichment (originally Stage F Phase 14b/14c,
// closing the gap Phase 14 deliberately deferred — see
// internal/upf/enrichproxy's package doc comment and docs/compliance/
// phase14-header-enrichment.md; transport mechanism redesigned afterward,
// see docs/compliance/header-enrichment-ringbuf-live-frames.md): it
// receives frames ebpf/xdp_upf_gtpu.c's ACTION_ENRICH diverts into the
// upf_enrich_ul_rb/upf_enrich_dl_rb ring buffers (still-GTP-U-
// encapsulated for uplink, fully-processed for downlink), extracts the
// inner HTTP request or ACK field, calls internal/upf/enrichproxy.Enrich
// or Frame.AdjustAck, and hands the rebuilt frame back to the kernel via
// BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES) — never via any network
// device.
//
// This is systems/dataplane engineering, not new 3GPP wire semantics — TS
// 29.244's Header Enrichment IE (already implemented, Phase 14) is what
// this component acts on; nothing here introduces a new 3GPP constant.
// Checksum/frame-length recomputation follows RFC 1071 (the Internet
// checksum algorithm) and RFC 793/9293 (TCP header fields), cited inline
// below.
package enrichrunner

import "encoding/binary"

// internetChecksum computes the RFC 1071 "Computing the Internet
// Checksum" one's-complement sum over data, used identically by IPv4
// (RFC 791 §3.1), UDP (RFC 768), and TCP (RFC 9293 §3.1, obsoletes RFC
// 793) for their respective header checksums. RFC 1071 §4(A)'s algorithm:
// sum 16-bit words in one's-complement arithmetic (carries wrapped back
// in), then take the one's complement of the result.
func internetChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// pseudoHeaderSum4 computes the IPv4 pseudo-header partial sum RFC 9293
// §3.1's "Checksum" field and RFC 768's UDP checksum both require: source
// address + destination address + zero-padded protocol + segment length,
// summed the same one's-complement way as internetChecksum, returned
// un-folded so the caller can add it to the real segment's own sum before
// folding once.
func pseudoHeaderSum4(src, dst [4]byte, protocol uint8, length uint16) uint32 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(protocol)
	sum += uint32(length)
	return sum
}

// pseudoHeaderSum6 is pseudoHeaderSum4's IPv6 analogue per RFC 8200
// §8.1's pseudo-header (128-bit addresses, 32-bit length, zero-padded
// next-header octet).
func pseudoHeaderSum6(src, dst [16]byte, nextHeader uint8, length uint32) uint32 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += length >> 16
	sum += length & 0xFFFF
	sum += uint32(nextHeader)
	return sum
}

// foldWith adds an un-folded partial sum (e.g. from pseudoHeaderSum4) to
// data's own internetChecksum-style sum and folds once, per RFC 1071
// §4(A)'s carry-wrap step.
func foldWith(partial uint32, data []byte) uint16 {
	sum := partial
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
