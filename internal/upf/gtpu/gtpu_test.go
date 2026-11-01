package gtpu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Golden vectors derived by hand from TS 29.281 Rel-15 Figure 5.1-1, not
// from MarshalEchoResponse (rule C14). Octet 1 = Version 1 (bits 8-6 =
// 001) | PT 1 (bit 5) | spare 0 (bit 4) | E 0 | S 1 | PN 0
// = 0b0011_0010 = 0x32.
var (
	// What vectorcore-sgw's PathProber.sendEchoLocked sends (Marshal with
	// S=1, MsgType=1, TEID=0, payloadLen=0): 8 mandatory octets + 4
	// optional-field octets, Length = 4.
	goldenEchoRequest = []byte{
		0x32,       // Version=1, PT=1, S=1
		0x01,       // Table 6.1-1: Echo Request
		0x00, 0x04, // Length: Seq(2)+N-PDU(1)+NextExt(1)
		0x00, 0x00, 0x00, 0x00, // TEID = 0 (§5.1)
		0x12, 0x34, // Sequence Number
		0x00, // N-PDU Number (unused)
		0x00, // Next Extension Header Type (unused)
	}
	// Echo Response to goldenEchoRequest: Length = 4 optional-field
	// octets + 2-octet Recovery IE (Figure 8.2-1: Type=14, Restart
	// counter=0 per §7.2.2) = 6.
	goldenEchoResponse = []byte{
		0x32,       // Version=1, PT=1, S=1
		0x02,       // Table 6.1-1: Echo Response
		0x00, 0x06, // Length
		0x00, 0x00, 0x00, 0x00, // TEID = 0
		0x12, 0x34, // Sequence Number copied from the request (§4.3.1)
		0x00, 0x00, // N-PDU Number, Next Extension Header Type
		0x0E, 0x00, // Recovery IE: Type 14, Restart counter 0
	}
)

func TestMarshalEchoResponse_Golden(t *testing.T) {
	got := MarshalEchoResponse(0x1234)
	if !bytes.Equal(got, goldenEchoResponse) {
		t.Fatalf("MarshalEchoResponse(0x1234)\n got % x\nwant % x", got, goldenEchoResponse)
	}
}

func TestParseHeader_GoldenEchoRequest(t *testing.T) {
	h, err := ParseHeader(goldenEchoRequest)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	want := Header{S: true, MsgType: MsgTypeEchoRequest, Length: 4, TEID: 0, Seq: 0x1234}
	if h != want {
		t.Fatalf("ParseHeader = %+v, want %+v", h, want)
	}
}

// TestParseHeader_AllFlagStates exercises every E/S/PN combination
// Figure 5.1-1 defines (rule C17): with any flag set, the 4 optional-field
// octets are present (NOTE 4) and the Sequence Number is read; with none
// set, the header is the bare 8 octets and Seq stays 0.
func TestParseHeader_AllFlagStates(t *testing.T) {
	for flags := uint8(0); flags < 8; flags++ {
		e, s, pn := flags&flagE != 0, flags&flagS != 0, flags&flagPN != 0
		pkt := []byte{0x30 | flags, 0xFF, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
		wantSeq := uint16(0)
		if flags != 0 {
			pkt[3] = 4
			pkt = append(pkt, 0xAB, 0xCD, 0x00, 0x00)
			wantSeq = 0xABCD
		}
		h, err := ParseHeader(pkt)
		if err != nil {
			t.Fatalf("flags %03b: ParseHeader: %v", flags, err)
		}
		if h.E != e || h.S != s || h.PN != pn {
			t.Fatalf("flags %03b: got E=%v S=%v PN=%v", flags, h.E, h.S, h.PN)
		}
		if h.Seq != wantSeq || h.TEID != 0xDEADBEEF || h.MsgType != 0xFF {
			t.Fatalf("flags %03b: got %+v", flags, h)
		}
	}
}

func TestParseHeader_Rejects(t *testing.T) {
	cases := map[string][]byte{
		"short":                     {0x32, 0x01, 0x00, 0x00},
		"version 2 (GTPv2-C)":       {0x48, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0},
		"PT=0 (GTP')":               {0x22, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0},
		"Length beyond packet":      {0x32, 0x01, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0, 0},
		"S set, Length < 4":         {0x32, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0},
		"S set, no optional octets": {0x32, 0x01, 0x00, 0x00, 0, 0, 0, 0},
	}
	for name, pkt := range cases {
		if _, err := ParseHeader(pkt); err == nil {
			t.Errorf("%s: ParseHeader accepted % x", name, pkt)
		}
	}
}

func FuzzParseHeader(f *testing.F) {
	f.Add(goldenEchoRequest)
	f.Add(goldenEchoResponse)
	f.Add([]byte{0x30, 0xFF, 0x00, 0x00, 0, 0, 0, 1})
	f.Add([]byte{0x34, 0xFF, 0x00, 0x04, 0, 0, 0, 1, 0, 0, 0, 0x85})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := ParseHeader(b)
		if err != nil {
			return
		}
		if mandatoryHeaderLen+int(h.Length) > len(b) {
			t.Fatalf("accepted Length %d beyond %d-byte packet", h.Length, len(b))
		}
	})
}

func newTestResponder(t *testing.T) (*Responder, *net.UDPConn) {
	t.Helper()
	r, err := Listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = r.Serve(ctx) }()
	peer, err := net.DialUDP("udp4", nil, r.LocalAddr())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	return r, peer
}

// TestResponder_AnswersEchoRequest is the live round trip vectorcore-sgw's
// prober depends on: its exact request bytes in, the golden response out,
// from the address it sent to.
func TestResponder_AnswersEchoRequest(t *testing.T) {
	r, peer := newTestResponder(t)
	if _, err := peer.Write(goldenEchoRequest); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no Echo Response: %v", err)
	}
	if !bytes.Equal(buf[:n], goldenEchoResponse) {
		t.Fatalf("Echo Response\n got % x\nwant % x", buf[:n], goldenEchoResponse)
	}
	if !from.IP.Equal(r.LocalAddr().IP) || from.Port != r.LocalAddr().Port {
		t.Fatalf("response from %s, want %s (§4.4.2.2/§4.4.3.2: source = request's destination)", from, r.LocalAddr())
	}
}

// TestResponder_IgnoresOtherMessages: G-PDUs (e.g. an unknown TEID the
// XDP program punted) and malformed packets get no reply.
func TestResponder_IgnoresOtherMessages(t *testing.T) {
	_, peer := newTestResponder(t)
	for _, pkt := range [][]byte{
		{0x30, 0xFF, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07, 0x45},    // G-PDU
		{0x32, 0x02, 0x00, 0x06, 0, 0, 0, 0, 0, 1, 0, 0, 0x0E, 0}, // Echo Response
		{0x32, 0x01}, // truncated
	} {
		if _, err := peer.Write(pkt); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	_ = peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := peer.Read(make([]byte, 64)); err == nil {
		t.Fatalf("got an unexpected %d-byte reply", n)
	}
}

// Extension-header golden vectors (audit H-5), derived by hand from TS
// 29.281 Rel-15 Figure 5.1-1 (octets 9-12) and Figures 5.2.1-1 /
// 5.2.2.2-1 / 5.2.2.2A-1 (rule C14), not from any encoder. Each is a
// G-PDU header followed by a 1-octet T-PDU stand-in (0x45).
var (
	// S=1 only: octet 1 = 0x30 | S(0x02) = 0x32; Length = 4 optional
	// octets + 1 payload octet.
	goldenGPDUSeq = []byte{0x32, 0xFF, 0x00, 0x05, 0, 0, 0, 7, 0x00, 0x2A, 0x00, 0x00, 0x45}
	// E=1 with one PDCP PDU Number extension (Figure 5.2.2.2-1: length
	// 0x01, two PDCP PDU number octets, Next Extension Header Type 0).
	// octet 1 = 0x30 | E(0x04) = 0x34; octet 12 = 0xC0 (Figure 5.2.1-3
	// "1100 0000 | PDCP PDU Number"); Length = 4 + 4 + 1.
	goldenGPDUPDCP = []byte{0x34, 0xFF, 0x00, 0x09, 0, 0, 0, 7, 0, 0, 0, 0xC0,
		0x01, 0x12, 0x34, 0x00, 0x45}
	// E=1, Long PDCP PDU Number (Figure 5.2.2.2A-1: 8 octets, length 0x02)
	// with Next Extension Header Type 0x85 (PDU Session Container), whose
	// 4-octet body here is length 0x01, two content octets, next type 0.
	goldenGPDULongPDCPThenPSC = []byte{0x34, 0xFF, 0x00, 0x11, 0, 0, 0, 7, 0, 0, 0, 0x03,
		0x02, 0x00, 0x00, 0x01, 0, 0, 0, 0x85,
		0x01, 0x00, 0x09, 0x00, 0x45}
	// E=1, an unknown type with bit 8 clear (0x41: "Comprehension of this
	// extension header is not required").
	goldenGPDUUnknownOptional = []byte{0x34, 0xFF, 0x00, 0x09, 0, 0, 0, 7, 0, 0, 0, 0x41,
		0x01, 0xAA, 0xBB, 0x00, 0x45}
	// E=1, an unknown type with bits 8-7 = "1 0" (0x86 is not in Figure
	// 5.2.1-3): comprehension required by the Endpoint Receiver.
	goldenGPDUUnknownRequired = []byte{0x34, 0xFF, 0x00, 0x09, 0, 0, 0, 7, 0, 0, 0, 0x86,
		0x01, 0xAA, 0xBB, 0x00, 0x45}
)

func TestParseExtensions_Golden(t *testing.T) {
	for _, c := range []struct {
		name    string
		pkt     []byte
		types   []uint8
		payload int
	}{
		{"no optional fields", []byte{0x30, 0xFF, 0x00, 0x01, 0, 0, 0, 7, 0x45}, nil, 8},
		{"S only", goldenGPDUSeq, nil, 12},
		{"PDCP PDU Number", goldenGPDUPDCP, []uint8{0xC0}, 16},
		{"Long PDCP then PDU Session Container", goldenGPDULongPDCPThenPSC, []uint8{0x03, 0x85}, 24},
		{"unknown, not required", goldenGPDUUnknownOptional, []uint8{0x41}, 16},
		{"unknown, required", goldenGPDUUnknownRequired, []uint8{0x86}, 16},
	} {
		h, err := ParseHeader(c.pkt)
		if err != nil {
			t.Fatalf("%s: ParseHeader: %v", c.name, err)
		}
		types, off, err := ParseExtensions(c.pkt, h)
		if err != nil {
			t.Fatalf("%s: ParseExtensions: %v", c.name, err)
		}
		if !bytes.Equal(types, c.types) || off != c.payload {
			t.Fatalf("%s: got types % x payload offset %d, want % x / %d", c.name, types, off, c.types, c.payload)
		}
		if c.pkt[off] != 0x45 {
			t.Fatalf("%s: payload offset %d does not land on the T-PDU", c.name, off)
		}
	}
}

// TestParseExtensions_AllFlagStates (rule C17): every E/S/PN combination.
// Any flag set means octets 9-12 are present (NOTE 4); only E makes the
// Next Extension Header Type meaningful (NOTE 3), so a non-zero octet 12
// with E clear is ignored.
func TestParseExtensions_AllFlagStates(t *testing.T) {
	for flags := uint8(0); flags < 8; flags++ {
		pkt := []byte{0x30 | flags, 0xFF, 0x00, 0x01, 0, 0, 0, 7, 0x45}
		want := 8
		if flags != 0 {
			// octet 12 = 0x41 would start a chain if evaluated; for E=1 it
			// is followed by a 4-octet extension.
			pkt = []byte{0x30 | flags, 0xFF, 0x00, 0x05, 0, 0, 0, 7, 0, 1, 0, 0x41, 0x45}
			want = 12
			if flags&flagE != 0 {
				pkt = []byte{0x30 | flags, 0xFF, 0x00, 0x09, 0, 0, 0, 7, 0, 1, 0, 0x41, 0x01, 0, 0, 0x00, 0x45}
				want = 16
			}
		}
		h, err := ParseHeader(pkt)
		if err != nil {
			t.Fatalf("flags %03b: ParseHeader: %v", flags, err)
		}
		_, off, err := ParseExtensions(pkt, h)
		if err != nil || off != want {
			t.Fatalf("flags %03b: payload offset %d, %v; want %d", flags, off, err, want)
		}
	}
}

func TestParseExtensions_Malformed(t *testing.T) {
	for _, c := range []struct {
		name string
		pkt  []byte
	}{
		{"extension length 0", []byte{0x34, 0xFF, 0x00, 0x08, 0, 0, 0, 7, 0, 0, 0, 0xC0, 0x00, 0, 0, 0}},
		{"extension beyond Length", []byte{0x34, 0xFF, 0x00, 0x06, 0, 0, 0, 7, 0, 0, 0, 0xC0, 0x01, 0, 0, 0}},
		{"chain runs off the end", []byte{0x34, 0xFF, 0x00, 0x08, 0, 0, 0, 7, 0, 0, 0, 0xC0, 0x01, 0, 0, 0xC0}},
		{"flags set, Length < 4", []byte{0x32, 0xFF, 0x00, 0x02, 0, 0, 0, 7, 0, 0}},
	} {
		h, err := ParseHeader(c.pkt)
		if err != nil {
			continue // rejected even earlier: also fine
		}
		if _, _, err := ParseExtensions(c.pkt, h); err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
	}
}

func TestComprehensionRequiredUnknown(t *testing.T) {
	for _, k := range []uint8{0x00, 0x03, 0x20, 0x40, 0x41, 0x7F, 0x81, 0x82, 0x83, 0x84, 0x85, 0xC0} {
		if ComprehensionRequiredUnknown(k) {
			t.Errorf("%#02x: reported unknown/comprehension-required", k)
		}
	}
	for _, u := range []uint8{0x80, 0x86, 0xBF, 0xC1, 0xC2, 0xFF} {
		if !ComprehensionRequiredUnknown(u) {
			t.Errorf("%#02x: not reported unknown/comprehension-required", u)
		}
	}
}

func FuzzParseExtensions(f *testing.F) {
	for _, s := range [][]byte{goldenGPDUSeq, goldenGPDUPDCP, goldenGPDULongPDCPThenPSC,
		goldenGPDUUnknownOptional, goldenGPDUUnknownRequired, goldenEchoRequest,
		goldenEchoRequestUnknownRequired, goldenEchoRequestPDCP, goldenSEHN, goldenErrorIndication} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := ParseHeader(b)
		if err != nil {
			return
		}
		_, off, err := ParseExtensions(b, h)
		if err == nil && (off < mandatoryHeaderLen || off > mandatoryHeaderLen+int(h.Length)) {
			t.Fatalf("payload offset %d outside the header's Length %d", off, h.Length)
		}
	})
}

// logRecorder counts records per level.
type logRecorder struct {
	mu    sync.Mutex
	warns []string
}

func (l *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (l *logRecorder) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		l.mu.Lock()
		l.warns = append(l.warns, r.Message)
		l.mu.Unlock()
	}
	return nil
}
func (l *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logRecorder) WithGroup(string) slog.Handler      { return l }
func (l *logRecorder) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.warns)
}

// goldenSEHN is the Supported Extension Headers Notification this UPF
// sends, derived by hand (rule C14) from TS 29.281 Rel-15 Figure 5.1-1
// and Figure 8.5-1, not from MarshalSupportedExtHeadersNotification:
//   - octet 1 = Version 1 | PT 1 | S 1 = 0x32 (§5.1: S shall be '1');
//     octet 2 = 31 = 0x1F (Table 6.1-1); TEID = 0 (§5.1).
//   - Length = 4 optional-field octets + IE (1 Type + 1 Length + 6 types)
//     = 12 = 0x000C.
//   - Sequence Number, N-PDU Number, Next Extension Header Type = 0.
//   - IE: Type = 141 = 0x8D, Length = n = 6, then the six types:
//     Figure 5.2.1-3 "1000 0001" RAN Container, "1000 0010" Long PDCP PDU
//     Number (NOTE 3), "1000 0011" Xw RAN Container, "1000 0100" NR RAN
//     Container, "1000 0101" PDU Session Container, "1100 0000" PDCP PDU
//     Number.
var goldenSEHN = []byte{0x32, 0x1F, 0x00, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0,
	0x8D, 0x06, 0x81, 0x82, 0x83, 0x84, 0x85, 0xC0}

// goldenEchoRequestUnknownRequired is the SGW's Echo Request (sequence
// 0xBEEF) with E=1 and one extension header of unknown type 0x86 (bits
// 8-7 "1 0": comprehension required by the Endpoint Receiver). octet 1 =
// 0x32 | E(0x04) = 0x36; Length = 4 + 4.
var goldenEchoRequestUnknownRequired = []byte{0x36, 0x01, 0x00, 0x08, 0, 0, 0, 0, 0xBE, 0xEF, 0, 0x86,
	0x01, 0xAA, 0xBB, 0x00}

// goldenEchoRequestPDCP is the same Echo Request with a known extension
// header (0xC0 PDCP PDU Number) instead; it must be answered.
var goldenEchoRequestPDCP = []byte{0x36, 0x01, 0x00, 0x08, 0, 0, 0, 0, 0xBE, 0xEF, 0, 0xC0,
	0x01, 0x12, 0x34, 0x00}

func TestMarshalSupportedExtHeadersNotification_Golden(t *testing.T) {
	if got := MarshalSupportedExtHeadersNotification(SupportedExtensionTypes); !bytes.Equal(got, goldenSEHN) {
		t.Fatalf("notification\n got % x\nwant % x", got, goldenSEHN)
	}
	// An empty list: Length = 4 + 2, IE Length n = 0 (Figure 8.5-1).
	want := []byte{0x32, 0x1F, 0x00, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0x8D, 0x00}
	if got := MarshalSupportedExtHeadersNotification(nil); !bytes.Equal(got, want) {
		t.Fatalf("empty notification\n got % x\nwant % x", got, want)
	}
	// It parses as a valid GTP-U message: S set, no extension chain.
	h, err := ParseHeader(goldenSEHN)
	if err != nil || !h.S || h.E || h.PN || h.MsgType != MsgTypeSupportedExtHeadersNotification || h.TEID != 0 {
		t.Fatalf("ParseHeader(notification) = %+v, %v", h, err)
	}
}

// TestSupportedExtensionTypes_AreTheAcceptedOnes: every listed type is
// comprehension-required (bit 8) and accepted; nothing else that is
// comprehension-required is accepted.
func TestSupportedExtensionTypes_AreTheAcceptedOnes(t *testing.T) {
	listed := map[uint8]bool{}
	for _, k := range SupportedExtensionTypes {
		listed[k] = true
	}
	for v := 0x80; v <= 0xFF; v++ {
		if accepted := !ComprehensionRequiredUnknown(uint8(v)); accepted != listed[uint8(v)] {
			t.Errorf("%#02x: accepted=%v, listed=%v", v, accepted, listed[uint8(v)])
		}
	}
}

// slowPathHarness is a Responder plus a peer that sends from one socket
// ("sender", any port) and owns a second socket standing in for its
// GTP-U port 2152 ("notify"), so tests can tell §4.4.2.5's destination
// port apart from the trigger's source port.
type slowPathHarness struct {
	r      *Responder
	rec    *logRecorder
	sender *net.UDPConn
	notify *net.UDPConn
}

// known, if non-nil, is installed as the TEID lookup before Serve starts.
func newSlowPathHarness(t *testing.T, known func(uint32) bool) *slowPathHarness {
	t.Helper()
	return newSlowPathHarnessHoldoff(t, known, time.Time{})
}

// newSlowPathHarnessHoldoff is newSlowPathHarness with Error Indications
// held off until holdoff (SetErrorIndicationHoldoff, before Serve).
func newSlowPathHarnessHoldoff(t *testing.T, known func(uint32) bool, holdoff time.Time) *slowPathHarness {
	t.Helper()
	rec := &logRecorder{}
	r, err := Listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, slog.New(rec))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	h := &slowPathHarness{r: r, rec: rec}
	for _, c := range []**net.UDPConn{&h.sender, &h.notify} {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		*c = conn
	}
	r.peerPort = h.notify.LocalAddr().(*net.UDPAddr).Port // before Serve starts
	r.knownTEID = known
	r.SetErrorIndicationHoldoff(holdoff)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = r.Serve(ctx) }()
	return h
}

func (h *slowPathHarness) send(t *testing.T, pkt []byte) {
	t.Helper()
	if _, err := h.sender.WriteToUDP(pkt, h.r.LocalAddr()); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
}

// read returns the next datagram on c and its source, or nil on timeout.
func read(c *net.UDPConn, wait time.Duration) ([]byte, *net.UDPAddr) {
	buf := make([]byte, 128)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	n, from, err := c.ReadFromUDP(buf)
	if err != nil {
		return nil, nil
	}
	return buf[:n], from
}

// TestResponder_SlowPathGPDU: §5.2.1 — each G-PDU with an unknown
// comprehension-required extension header gets a Supported Extension
// Headers Notification on the originator's port 2152 (§4.4.2.5), from the
// address it was sent to (§4.4.3.5), and is otherwise discarded with an
// error logged; a burst is logged once (warnLimited). G-PDUs with only
// skippable extensions get no notification and are not an error.
func TestResponder_SlowPathGPDU(t *testing.T) {
	h := newSlowPathHarness(t, nil)
	h.send(t, goldenGPDUPDCP)
	h.send(t, goldenGPDUUnknownOptional)
	for i := 0; i < 5; i++ {
		h.send(t, goldenGPDUUnknownRequired)
	}
	for i := 0; i < 5; i++ {
		got, from := read(h.notify, 2*time.Second)
		if !bytes.Equal(got, goldenSEHN) {
			t.Fatalf("notification %d\n got % x\nwant % x", i, got, goldenSEHN)
		}
		if !from.IP.Equal(h.r.LocalAddr().IP) || from.Port != h.r.LocalAddr().Port {
			t.Fatalf("notification from %s, want %s (§4.4.3.5)", from, h.r.LocalAddr())
		}
	}
	if got, _ := read(h.notify, 300*time.Millisecond); got != nil {
		t.Fatalf("extra notification % x (the known/optional-extension G-PDUs must not trigger one)", got)
	}
	if got, _ := read(h.sender, 100*time.Millisecond); got != nil {
		t.Fatalf("reply % x sent to the trigger's source port, want none there", got)
	}
	if got := h.rec.count(); got != 1 {
		t.Fatalf("warnings = %d, want 1 (one error for the burst of unknown comprehension-required G-PDUs)", got)
	}
}

// TestResponder_EchoRequestExtensions: §5.2.1 covers requests too. An Echo
// Request with an unknown comprehension-required extension header gets a
// notification and no Echo Response; one with a known extension header
// is answered as usual.
func TestResponder_EchoRequestExtensions(t *testing.T) {
	h := newSlowPathHarness(t, nil)
	h.send(t, goldenEchoRequestUnknownRequired)
	if got, _ := read(h.notify, 2*time.Second); !bytes.Equal(got, goldenSEHN) {
		t.Fatalf("notification\n got % x\nwant % x", got, goldenSEHN)
	}
	if got, _ := read(h.sender, 300*time.Millisecond); got != nil {
		t.Fatalf("discarded Echo Request was answered: % x", got)
	}
	if got := h.rec.count(); got != 1 {
		t.Fatalf("warnings = %d, want 1", got)
	}

	h.send(t, goldenEchoRequestPDCP)
	// Figure 5.1-1 / 8.2-1 by hand: S=1, type 2, Length 6, TEID 0, the
	// request's sequence 0xBEEF, Recovery(14) with restart counter 0.
	want := []byte{0x32, 0x02, 0x00, 0x06, 0, 0, 0, 0, 0xBE, 0xEF, 0, 0, 0x0E, 0}
	if got, _ := read(h.sender, 2*time.Second); !bytes.Equal(got, want) {
		t.Fatalf("Echo Response\n got % x\nwant % x", got, want)
	}
	if got, _ := read(h.notify, 300*time.Millisecond); got != nil {
		t.Fatalf("known extension triggered a notification: % x", got)
	}
}

// goldenErrorIndication is the Error Indication for a G-PDU with TEID 7
// sent to 10.0.0.1, derived by hand (rule C14) from TS 29.281 Rel-15
// Figures 5.1-1, 8.3-1 and 8.4-1, not from MarshalErrorIndication:
//   - octet 1 = Version 1 | PT 1 | S 1 = 0x32 (§5.1: S shall be '1');
//     octet 2 = 26 = 0x1A (Table 6.1-1); TEID = 0 (§5.1).
//   - Length = 4 optional-field octets + TEID Data I (1 + 4) + GTP-U Peer
//     Address (1 + 2 + 4) = 16 = 0x0010.
//   - Sequence Number, N-PDU Number, Next Extension Header Type = 0.
//   - TEID Data I: Type = 16 = 0x10, TEID 0x00000007 (Figure 8.3-1).
//   - GTP-U Peer Address: Type = 133 = 0x85, Length = 0x0004, 10.0.0.1
//     (Figure 8.4-1).
//
// It is byte-for-byte the vector vectorcore-sgw's own Error Indication
// sender is tested against (internal/sgwu/gtpu/header_test.go
// TestErrorIndicationHeaderWire: header 32 1A 00 10 00.., TEID IE
// 10 00 00 00 07, peer IE 85 00 04 0A 00 00 01).
var goldenErrorIndication = []byte{0x32, 0x1A, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0,
	0x10, 0x00, 0x00, 0x00, 0x07,
	0x85, 0x00, 0x04, 0x0A, 0x00, 0x00, 0x01}

func TestMarshalErrorIndication_Golden(t *testing.T) {
	if got := MarshalErrorIndication(7, netip.MustParseAddr("10.0.0.1")); !bytes.Equal(got, goldenErrorIndication) {
		t.Fatalf("Error Indication\n got % x\nwant % x", got, goldenErrorIndication)
	}
	// IPv6 peer: §8.4 Length 16; message Length = 4 + 5 + 3 + 16 = 28.
	v6 := netip.MustParseAddr("2001:db8::1")
	want := append([]byte{0x32, 0x1A, 0x00, 0x1C, 0, 0, 0, 0, 0, 0, 0, 0,
		0x10, 0xDE, 0xAD, 0xBE, 0xEF, 0x85, 0x00, 0x10}, v6.AsSlice()...)
	if got := MarshalErrorIndication(0xDEADBEEF, v6); !bytes.Equal(got, want) {
		t.Fatalf("IPv6 Error Indication\n got % x\nwant % x", got, want)
	}
	// An IPv4-mapped IPv6 address is encoded as IPv4 (Length 4).
	if got := MarshalErrorIndication(7, netip.MustParseAddr("::ffff:10.0.0.1")); !bytes.Equal(got, goldenErrorIndication) {
		t.Fatalf("mapped address\n got % x\nwant % x", got, goldenErrorIndication)
	}
	h, err := ParseHeader(goldenErrorIndication)
	if err != nil || !h.S || h.E || h.PN || h.MsgType != MsgTypeErrorIndication || h.TEID != 0 {
		t.Fatalf("ParseHeader(Error Indication) = %+v, %v", h, err)
	}
}

// gpdu builds a plain G-PDU (no optional fields) with TEID teid and a
// 1-octet T-PDU stand-in.
func gpdu(teid uint32) []byte {
	b := []byte{0x30, 0xFF, 0x00, 0x01, 0, 0, 0, 0, 0x45}
	binary.BigEndian.PutUint32(b[4:8], teid)
	return b
}

// TestResponder_ErrorIndication (§7.3.1): a G-PDU whose TEID has no
// context gets an Error Indication on the originator's port 2152
// (§4.4.2.4), from this endpoint's address (§4.4.3.4), carrying the TEID
// and this endpoint's address as the GTP-U Peer Address. A known TEID and
// TEID 0 get none.
func TestResponder_ErrorIndication(t *testing.T) {
	h := newSlowPathHarness(t, func(teid uint32) bool { return teid == 0x1111 })
	h.send(t, gpdu(0x1111))     // known: no reply
	h.send(t, gpdu(0))          // all zeros: discard only
	h.send(t, gpdu(0xCAFEF00D)) // unknown: Error Indication
	got, from := read(h.notify, 2*time.Second)
	want := MarshalErrorIndication(0xCAFEF00D, netip.MustParseAddr("127.0.0.1"))
	if !bytes.Equal(got, want) {
		t.Fatalf("Error Indication\n got % x\nwant % x", got, want)
	}
	if want[13] != 0xCA || want[16] != 0x0D || want[20] != 127 {
		t.Fatal("expected TEID Data I = the G-PDU's TEID and Peer Address = 127.0.0.1")
	}
	if !from.IP.Equal(h.r.LocalAddr().IP) || from.Port != h.r.LocalAddr().Port {
		t.Fatalf("Error Indication from %s, want %s (§4.4.3.4)", from, h.r.LocalAddr())
	}
	if got, _ := read(h.notify, 300*time.Millisecond); got != nil {
		t.Fatalf("unexpected extra message % x (known TEID / TEID 0 must not trigger one)", got)
	}
	if got, _ := read(h.sender, 100*time.Millisecond); got != nil {
		t.Fatalf("reply % x sent to the trigger's source port, want none there", got)
	}
}

// TestResponder_NoErrorIndicationWithoutLookup: with no context lookup
// installed nothing is known, so nothing is claimed unknown either.
func TestResponder_NoErrorIndicationWithoutLookup(t *testing.T) {
	h := newSlowPathHarness(t, nil)
	h.send(t, gpdu(0xCAFEF00D))
	if got, _ := read(h.notify, 300*time.Millisecond); got != nil {
		t.Fatalf("Error Indication sent with no TEID lookup: % x", got)
	}
}

// TestResponder_ErrorIndicationHoldoff (audit H-1): TS 23.007 Rel-15
// §17.1b.1 — "The PGW-U shall not send Error indication message for a
// configurable period after an PGW-U restart when the PGW-U receives G-PDU
// not matching any PDRs." None during the period, then as usual.
func TestResponder_ErrorIndicationHoldoff(t *testing.T) {
	h := newSlowPathHarnessHoldoff(t, func(uint32) bool { return false }, time.Now().Add(400*time.Millisecond))
	h.send(t, gpdu(0xCAFEF00D))
	if got, _ := read(h.notify, 200*time.Millisecond); got != nil {
		t.Fatalf("Error Indication sent during the restart holdoff: % x", got)
	}
	time.Sleep(300 * time.Millisecond)
	h.send(t, gpdu(0xCAFEF00D))
	if got, _ := read(h.notify, 2*time.Second); !bytes.Equal(got, MarshalErrorIndication(0xCAFEF00D, netip.MustParseAddr("127.0.0.1"))) {
		t.Fatalf("after the holdoff: got % x, want an Error Indication", got)
	}
}

// report builds a struct upf_teid_report as ebpf/xdp_upf_gtpu.c fills it.
func report(teid uint32, src, dst netip.Addr) []byte {
	b := make([]byte, unknownTEIDReportLen)
	binary.NativeEndian.PutUint32(b[0:4], teid)
	copy(b[4:8], src.AsSlice())
	copy(b[8:12], dst.AsSlice())
	return b
}

func TestParseUnknownTEIDReport(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	got, err := ParseUnknownTEIDReport(report(0x42, a, b))
	if err != nil || got != (UnknownTEIDReport{TEID: 0x42, Src: a, Dst: b}) {
		t.Fatalf("got %+v, %v", got, err)
	}
	for name, rec := range map[string][]byte{
		"short":       report(0x42, a, b)[:11],
		"teid 0":      report(0, a, b),
		"src 0.0.0.0": report(0x42, netip.IPv4Unspecified(), b),
	} {
		if _, err := ParseUnknownTEIDReport(rec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseUnknownTEIDReport(f *testing.F) {
	f.Add(report(0x42, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		rep, err := ParseUnknownTEIDReport(b)
		if err == nil && (rep.TEID == 0 || !rep.Src.Is4() || !rep.Dst.Is4() || rep.Src.IsUnspecified()) {
			t.Fatalf("accepted invalid report %+v", rep)
		}
	})
}

// chanReports is a ReportSource fed by a test.
type chanReports struct {
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (c *chanReports) Read() ([]byte, error) {
	select {
	case b := <-c.ch:
		return b, nil
	case <-c.closed:
		return nil, errors.New("closed")
	}
}

func (c *chanReports) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

// TestRunUnknownTEIDReports (dataplane.unknown_teid: drop): an XDP report
// for an unknown TEID addressed to this endpoint becomes an Error
// Indication to the G-PDU's source; reports for another destination, for
// a TEID PFCP state knows, and malformed records produce none; cancelling
// ctx stops the runner.
func TestRunUnknownTEIDReports(t *testing.T) {
	h := newSlowPathHarness(t, func(teid uint32) bool { return teid == 0x1111 })
	src := &chanReports{ch: make(chan []byte), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.r.RunUnknownTEIDReports(ctx, src) }()

	// The G-PDU's source is a different address from this endpoint's, so
	// the destination (source) and the Peer Address (local) are told apart.
	local := netip.MustParseAddr("127.0.0.1")
	peer := netip.MustParseAddr("127.0.0.2")
	peerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: peer.AsSlice(), Port: h.r.peerPort})
	if err != nil {
		t.Skipf("cannot bind %s: %v", peer, err)
	}
	defer peerConn.Close()
	src.ch <- report(0x2222, peer, netip.MustParseAddr("192.0.2.9")) // not addressed to us
	src.ch <- report(0x1111, peer, local)                            // known TEID
	src.ch <- []byte{1, 2, 3}                                        // malformed
	src.ch <- report(0x3333, peer, local)                            // unknown: Error Indication
	got, from := read(peerConn, 2*time.Second)
	if want := MarshalErrorIndication(0x3333, local); !bytes.Equal(got, want) {
		t.Fatalf("Error Indication\n got % x\nwant % x", got, want)
	}
	if !from.IP.Equal(local.AsSlice()) {
		t.Fatalf("Error Indication from %s, want %s (§4.4.3.4)", from, local)
	}
	if got, _ := read(peerConn, 300*time.Millisecond); got != nil {
		t.Fatalf("unexpected extra message % x", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunUnknownTEIDReports returned %v after cancel", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunUnknownTEIDReports did not stop after cancel")
	}
}
