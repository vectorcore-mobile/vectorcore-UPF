package enrichrunner

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildDownlinkTestFrame is buildTestFrame's downlink-direction analogue
// (Stage F Phase 14c): the inner IP addresses are the origin server's own
// (source) and the UE's (destination) — the reverse of buildTestFrame's
// fixed UE-source/server-destination shape — matching a real downlink
// frame ebpf/xdp_upf_gtpu.c's handle_downlink would redirect after
// encapsulating a genuine SGi-arriving response.
func buildDownlinkTestFrame(t *testing.T, payload []byte, teid uint32, srcPort, dstPort uint16, seq, ack uint32, flags uint8) []byte {
	t.Helper()
	buf := make([]byte, ethHeaderLen+ipv4HeaderLen+udpHeaderLen+gtpuHeaderLen+ipv4HeaderLen+tcpHeaderLen+len(payload))

	binary.BigEndian.PutUint16(buf[12:14], etherTypeIPv4)

	outer := buf[ethHeaderLen:]
	outer[0] = 0x45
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
	gtpu[0] = 0x30
	gtpu[1] = 0xFF
	binary.BigEndian.PutUint16(gtpu[2:4], uint16(len(buf)-ethHeaderLen-ipv4HeaderLen-udpHeaderLen-gtpuHeaderLen))
	binary.BigEndian.PutUint32(gtpu[4:8], teid)

	inner := gtpu[gtpuHeaderLen:]
	inner[0] = 0x45
	binary.BigEndian.PutUint16(inner[2:4], uint16(len(buf)-ethHeaderLen-ipv4HeaderLen-udpHeaderLen-gtpuHeaderLen))
	inner[8] = 64
	inner[9] = ipProtoTCP
	copy(inner[12:16], []byte{203, 0, 113, 5})   // origin server (downlink source)
	copy(inner[16:20], []byte{198, 51, 100, 10}) // UE (downlink destination)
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

	f, ok := ParseFrame(buf)
	if !ok {
		t.Fatal("buildDownlinkTestFrame: constructed frame does not parse")
	}
	f.recomputeInnerChecksums()
	return buf
}

// TestRunner_DownlinkAckAdjustedWhenDeltaPending proves Stage F Phase
// 14c's closed gap end to end: an uplink enrichment insertion records a
// pending delta, and the origin's downlink ACK on the same connection
// (reverse 4-tuple) is decreased by that same delta, per flow.go's own
// documented reasoning (RFC 9293 §3.4 sequence-number-space translation).
func TestRunner_DownlinkAckAdjustedWhenDeltaPending(t *testing.T) {
	req := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\n\r\n")
	upFrame := buildTestFrame(t, req, 0x42, 51000, 80, 1000, 2000, 0)

	tx := &fakeTx{}
	fars := &fakeFARs{byTEID: map[uint32][2]string{0x42: {"X-WAP-Network-Client-MSISDN", "15551234567"}}}
	r := New(&fakeRx{frames: nil}, tx, tx, fars, discardLogger())
	r.handleFrame(upFrame)

	enrichedLen := len(tx.written[0])
	delta := enrichedLen - len(upFrame)
	if delta <= 0 {
		t.Fatal("test setup error: enrichment should have grown the frame")
	}

	// The origin's response, acknowledging bytes at the server's own
	// stream position — which now runs `delta` bytes ahead of what the UE
	// itself sent, since the server counted the inserted header.
	const originalAck = uint32(5000)
	dlFrame := buildDownlinkTestFrame(t, []byte("HTTP/1.1 200 OK\r\n\r\n"), 0x77, 80, 51000, 9000, originalAck, 0)
	tx.written = nil
	r.handleFrame(dlFrame)

	if len(tx.written) != 1 {
		t.Fatalf("WriteFrame called %d times, want 1", len(tx.written))
	}
	g, ok := ParseFrame(tx.written[0])
	if !ok {
		t.Fatal("forwarded downlink frame does not parse")
	}
	wantAck := originalAck - uint32(delta)
	if g.AckNum() != wantAck {
		t.Fatalf("downlink AckNum = %d, want %d (original %d - pending delta %d)", g.AckNum(), wantAck, originalAck, delta)
	}
}

// TestRunner_DownlinkForwardedUnmodifiedWhenNoDeltaPending proves the
// common case is untouched: a downlink frame on a flow with no recorded
// uplink insertion passes through byte-for-byte (same fail-open
// philosophy as every other "nothing to do here" path in this package).
func TestRunner_DownlinkForwardedUnmodifiedWhenNoDeltaPending(t *testing.T) {
	dlFrame := buildDownlinkTestFrame(t, []byte("HTTP/1.1 200 OK\r\n\r\n"), 0x77, 80, 51000, 9000, 5000, 0)
	tx := &fakeTx{}
	r := New(&fakeRx{frames: nil}, tx, tx, &fakeFARs{byTEID: map[uint32][2]string{}}, discardLogger())
	r.handleFrame(dlFrame)

	if len(tx.written) != 1 || !bytes.Equal(tx.written[0], dlFrame) {
		t.Fatal("downlink frame with no pending delta must be forwarded unmodified")
	}
}

// TestRunner_DownlinkNeverConsultsFARLookup proves handleDownlink's own
// documented rule: the downlink direction never re-queries FARLookup, it
// only reads this component's own flowTable state — a fars stub that
// panics on any call confirms this rather than merely asserting behavior
// indirectly.
func TestRunner_DownlinkNeverConsultsFARLookup(t *testing.T) {
	dlFrame := buildDownlinkTestFrame(t, []byte("HTTP/1.1 200 OK\r\n\r\n"), 0x77, 80, 51000, 9000, 5000, 0)
	tx := &fakeTx{}
	r := New(&fakeRx{frames: nil}, tx, tx, panicFARs{}, discardLogger())
	r.handleFrame(dlFrame) // must not panic
	if len(tx.written) != 1 {
		t.Fatalf("WriteFrame called %d times, want 1", len(tx.written))
	}
}

type panicFARs struct{}

func (panicFARs) HeaderEnrichmentForTEID(uint32) (string, string, bool) {
	panic("handleDownlink must never consult FARLookup")
}
