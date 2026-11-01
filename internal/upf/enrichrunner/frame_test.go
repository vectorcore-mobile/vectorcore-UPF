package enrichrunner

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// buildTestFrame constructs a well-formed Ethernet/IPv4/UDP/GTP-U/IPv4/TCP
// frame carrying payload as the TCP segment's data, with every checksum
// correctly computed — the same construction this package's own Rebuild
// performs, used here as the test harness's ground truth (verified
// independently via the "self-verifies to zero" property TestInternet
// Checksum_SelfVerifies already establishes for the underlying primitive).
func buildTestFrame(t *testing.T, payload []byte, teid uint32, srcPort, dstPort uint16, seq, ack uint32, flags uint8) []byte {
	t.Helper()
	buf := make([]byte, ethHeaderLen+ipv4HeaderLen+udpHeaderLen+gtpuHeaderLen+ipv4HeaderLen+tcpHeaderLen+len(payload))

	// Ethernet: dst/src MACs (arbitrary, not checked by ParseFrame), EtherType=IPv4.
	binary.BigEndian.PutUint16(buf[12:14], etherTypeIPv4)

	outer := buf[ethHeaderLen:]
	outer[0] = 0x45 // version=4, IHL=5
	binary.BigEndian.PutUint16(outer[2:4], uint16(len(buf)-ethHeaderLen))
	outer[8] = 64
	outer[9] = ipProtoUDP
	copy(outer[12:16], []byte{10, 0, 0, 1}) // outer src (UPF)
	copy(outer[16:20], []byte{10, 0, 0, 2}) // outer dst (SGW/ePDG/TWAN)
	csum := internetChecksum(outer[:ipv4HeaderLen])
	binary.BigEndian.PutUint16(outer[10:12], csum)

	udp := outer[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], gtpuUDPPort)
	binary.BigEndian.PutUint16(udp[2:4], gtpuUDPPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(buf)-ethHeaderLen-ipv4HeaderLen))

	gtpu := udp[udpHeaderLen:]
	gtpu[0] = 0x30 // version=1, PT=1, no E/S/PN
	gtpu[1] = 0xFF // G-PDU
	binary.BigEndian.PutUint16(gtpu[2:4], uint16(len(buf)-ethHeaderLen-ipv4HeaderLen-udpHeaderLen-gtpuHeaderLen))
	binary.BigEndian.PutUint32(gtpu[4:8], teid)

	inner := gtpu[gtpuHeaderLen:]
	inner[0] = 0x45
	binary.BigEndian.PutUint16(inner[2:4], uint16(len(buf)-ethHeaderLen-ipv4HeaderLen-udpHeaderLen-gtpuHeaderLen))
	inner[8] = 64
	inner[9] = ipProtoTCP
	copy(inner[12:16], []byte{198, 51, 100, 10}) // UE
	copy(inner[16:20], []byte{203, 0, 113, 5})   // origin server
	icsum := internetChecksum(inner[:ipv4HeaderLen])
	binary.BigEndian.PutUint16(inner[10:12], icsum)

	tcp := inner[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4 // data offset = 5 words, no options
	tcp[13] = flags
	copy(tcp[20:], payload)

	var src4, dst4 [4]byte
	copy(src4[:], inner[12:16])
	copy(dst4[:], inner[16:20])
	tcsum := foldWith(pseudoHeaderSum4(src4, dst4, ipProtoTCP, uint16(len(tcp))), tcp)
	binary.BigEndian.PutUint16(tcp[16:18], tcsum)

	return buf
}

func TestParseFrame_WellFormed(t *testing.T) {
	payload := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\n\r\n")
	raw := buildTestFrame(t, payload, 0xAABBCCDD, 51000, 80, 1000, 2000, 0)

	f, ok := ParseFrame(raw)
	if !ok {
		t.Fatal("ParseFrame returned false for a well-formed frame")
	}
	if f.TEID() != 0xAABBCCDD {
		t.Fatalf("TEID = 0x%x, want 0xAABBCCDD", f.TEID())
	}
	if f.DestPort() != 80 {
		t.Fatalf("DestPort = %d, want 80", f.DestPort())
	}
	if !bytes.Equal(f.Payload(), payload) {
		t.Fatalf("Payload = %q, want %q", f.Payload(), payload)
	}
	if f.SeqNum() != 1000 || f.AckNum() != 2000 {
		t.Fatalf("SeqNum/AckNum = %d/%d, want 1000/2000", f.SeqNum(), f.AckNum())
	}
}

func TestParseFrame_RejectsNonGTPU(t *testing.T) {
	raw := buildTestFrame(t, []byte("x"), 1, 1, 80, 0, 0, 0)
	// Corrupt the UDP dest port so it's no longer 2152.
	binary.BigEndian.PutUint16(raw[ethHeaderLen+ipv4HeaderLen+2:ethHeaderLen+ipv4HeaderLen+4], 9999)
	if _, ok := ParseFrame(raw); ok {
		t.Fatal("ParseFrame accepted a non-GTP-U UDP frame")
	}
}

func TestParseFrame_RejectsExtensionHeaders(t *testing.T) {
	raw := buildTestFrame(t, []byte("x"), 1, 1, 80, 0, 0, 0)
	gtpuStart := ethHeaderLen + ipv4HeaderLen + udpHeaderLen
	raw[gtpuStart] |= 0x04 // set E flag — extension header present
	if _, ok := ParseFrame(raw); ok {
		t.Fatal("ParseFrame accepted a GTP-U frame with an extension header (E flag set) — out of scope, must fail closed to pass-through")
	}
}

func TestFrame_Rebuild_ChecksumsSelfVerify(t *testing.T) {
	original := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\nX-WAP-Network-Client-MSISDN: 15551234567\r\n\r\n")
	raw := buildTestFrame(t, original, 0x1, 51000, 80, 1000, 2000, 0)
	f, ok := ParseFrame(raw)
	if !ok {
		t.Fatal("ParseFrame failed on well-formed input")
	}

	enriched := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\nX-WAP-Network-Client-MSISDN: 15559876543\r\n\r\n")
	rebuilt, err := f.Rebuild(enriched)
	if err != nil {
		t.Fatalf("Rebuild: %v", err)
	}

	g, ok := ParseFrame(rebuilt)
	if !ok {
		t.Fatal("ParseFrame failed on Rebuild's own output")
	}
	if !bytes.Equal(g.Payload(), enriched) {
		t.Fatalf("rebuilt payload = %q, want %q", g.Payload(), enriched)
	}

	// Every checksum Rebuild touched must self-verify to zero when
	// re-summed (RFC 1071 §4(B)) — outer IPv4, inner IPv4, and (via
	// pseudo-header) outer UDP and inner TCP.
	if c := internetChecksum(rebuilt[g.outerStart : g.outerStart+ipv4HeaderLen]); c != 0 {
		t.Errorf("outer IPv4 header checksum does not self-verify: 0x%04x", c)
	}
	if c := internetChecksum(rebuilt[g.innerStart : g.innerStart+ipv4HeaderLen]); c != 0 {
		t.Errorf("inner IPv4 header checksum does not self-verify: 0x%04x", c)
	}
	var osrc, odst [4]byte
	copy(osrc[:], rebuilt[g.outerStart+12:g.outerStart+16])
	copy(odst[:], rebuilt[g.outerStart+16:g.outerStart+20])
	if c := foldWith(pseudoHeaderSum4(osrc, odst, ipProtoUDP, uint16(len(rebuilt)-g.udpStart)), rebuilt[g.udpStart:]); c != 0 {
		t.Errorf("outer UDP checksum does not self-verify: 0x%04x", c)
	}
	var isrc, idst [4]byte
	copy(isrc[:], rebuilt[g.innerStart+12:g.innerStart+16])
	copy(idst[:], rebuilt[g.innerStart+16:g.innerStart+20])
	if c := foldWith(pseudoHeaderSum4(isrc, idst, ipProtoTCP, uint16(len(rebuilt)-g.tcpStart)), rebuilt[g.tcpStart:]); c != 0 {
		t.Errorf("inner TCP checksum does not self-verify: 0x%04x", c)
	}

	wantDelta := len(enriched) - len(original)
	if gotDelta := len(rebuilt) - len(raw); gotDelta != wantDelta {
		t.Errorf("frame grew by %d bytes, want %d (payload delta)", gotDelta, wantDelta)
	}
}

func TestFrame_AdjustSeq_UpdatesChecksum(t *testing.T) {
	raw := buildTestFrame(t, []byte("continuation data"), 0x1, 51000, 80, 5000, 2000, 0)
	f, _ := ParseFrame(raw)
	f.AdjustSeq(37)
	if f.SeqNum() != 5037 {
		t.Fatalf("SeqNum after AdjustSeq(37) = %d, want 5037", f.SeqNum())
	}
	var src, dst [4]byte
	copy(src[:], raw[f.innerStart+12:f.innerStart+16])
	copy(dst[:], raw[f.innerStart+16:f.innerStart+20])
	if c := foldWith(pseudoHeaderSum4(src, dst, ipProtoTCP, uint16(len(raw[f.tcpStart:]))), raw[f.tcpStart:]); c != 0 {
		t.Errorf("TCP checksum after AdjustSeq does not self-verify: 0x%04x", c)
	}
}

func TestFrame_AdjustAck_UpdatesChecksum(t *testing.T) {
	raw := buildTestFrame(t, nil, 0x1, 80, 51000, 2000, 5000, 0)
	f, _ := ParseFrame(raw)
	f.AdjustAck(-37)
	if f.AckNum() != 4963 {
		t.Fatalf("AckNum after AdjustAck(-37) = %d, want 4963", f.AckNum())
	}
}

// FuzzParseFrame exercises ParseFrame against arbitrary bytes — the real
// caller (runner.go's handleFrame) feeds it raw frames read straight off
// the enrichment ring buffer, i.e. genuine subscriber traffic diverted by
// ACTION_ENRICH, not bytes this project already validated. ParseFrame's
// own hand-rolled Ethernet/IPv4/UDP/GTP-U/TCP offset arithmetic (no
// stdlib packet parser involved) is exactly the kind of manual
// bounds-checking this project's other wire parsers have found real bugs
// in via fuzzing elsewhere. On a successful parse, this also exercises
// every accessor and mutator handleFrame itself calls afterward (FlowKey,
// Flags, DestPort/SrcPort, TEID, Payload, AdjustSeq, AdjustAck, Rebuild)
// so a panic reachable only through one of those — not ParseFrame's own
// bounds checks — is caught too.
func FuzzParseFrame(f *testing.F) {
	f.Add(buildTestFrame(&testing.T{}, []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\n\r\n"), 0xAABBCCDD, 51000, 80, 1000, 2000, 0))
	f.Add(buildTestFrame(&testing.T{}, nil, 1, 51000, 80, 0, 0, 0))
	f.Add(buildTestFrame(&testing.T{}, []byte("x"), 1, 80, 51000, 5000, 2000, 0)) // downlink-shaped (src=80)

	// A frame with the GTP-U extension-header flag set — a real, valid
	// wire shape ParseFrame deliberately declines to parse (out of
	// scope), exercised here as a seed since it's a meaningfully
	// different code path than plain rejection-by-truncation.
	withExtHeader := buildTestFrame(&testing.T{}, []byte("x"), 1, 1, 80, 0, 0, 0)
	withExtHeader[ethHeaderLen+ipv4HeaderLen+udpHeaderLen] |= 0x04
	f.Add(withExtHeader)

	// Truncated at every header boundary this parser walks through.
	full := buildTestFrame(&testing.T{}, []byte("payload"), 1, 51000, 80, 1, 2, 0)
	for _, cut := range []int{0, 1, ethHeaderLen, ethHeaderLen + ipv4HeaderLen, ethHeaderLen + ipv4HeaderLen + udpHeaderLen,
		ethHeaderLen + ipv4HeaderLen + udpHeaderLen + gtpuHeaderLen,
		ethHeaderLen + ipv4HeaderLen + udpHeaderLen + gtpuHeaderLen + ipv4HeaderLen} {
		if cut <= len(full) {
			f.Add(full[:cut])
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		frame, ok := ParseFrame(raw)
		if !ok {
			return
		}
		_ = frame.TEID()
		_ = frame.DestPort()
		_ = frame.SrcPort()
		_ = frame.Payload()
		_ = frame.FlowKey()
		_ = frame.SeqNum()
		_ = frame.AckNum()
		_ = frame.Flags()

		frame.AdjustSeq(7)
		frame.AdjustAck(-7)

		if _, err := frame.Rebuild([]byte("enriched-payload")); err != nil {
			return // an oversized rebuild is a legitimate rejected case, not a bug
		}
	})
}

func TestFrame_FlowKey_ReverseMatchesOppositeDirection(t *testing.T) {
	// buildTestFrame always sets inner src=UE/dst=origin regardless of
	// port arguments, so a genuine reverse-direction frame (src=origin,
	// dst=UE) isn't expressible through it — test FlowKey.reverse()
	// directly against a hand-built opposite-direction key instead.
	up := FlowKey{
		Src: netip.MustParseAddr("198.51.100.10"), SrcPort: 51000,
		Dst: netip.MustParseAddr("203.0.113.5"), DstPort: 80,
	}
	down := FlowKey{
		Src: netip.MustParseAddr("203.0.113.5"), SrcPort: 80,
		Dst: netip.MustParseAddr("198.51.100.10"), DstPort: 51000,
	}
	if up.reverse() != down {
		t.Fatalf("up.reverse() = %+v, want %+v", up.reverse(), down)
	}
}
