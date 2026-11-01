package nas

import (
	"bytes"
	"testing"
)

// TestParseRequest_GoldenBytes is a hand-built PDU SESSION ESTABLISHMENT
// REQUEST matching TS 24.501 §9.7.1's fixed header (EPD=0x2e, PDU Session
// ID, PTI, MsgType=0xC1) plus a PDU Session Type IE (tag 0x9, value
// 1=IPv4) — not derived from this package's own encoder (C6/C14
// discipline: an independently hand-assembled wire vector).
func TestParseRequest_GoldenBytes(t *testing.T) {
	raw := []byte{epd5GSM, 0x01, 0x02, MsgTypePDUSessionEstablishmentRequest, 0x91}
	req, err := ParseRequest(raw)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if req.PTI != 0x02 {
		t.Errorf("PTI = %#x, want 0x02", req.PTI)
	}
	if req.PDUSessionType != PDUSessionTypeIPv4 {
		t.Errorf("PDUSessionType = %d, want %d (IPv4)", req.PDUSessionType, PDUSessionTypeIPv4)
	}
}

func TestParseRequest_NoPDUSessionTypeIE(t *testing.T) {
	// §8.3.1.2: the IE is conditional, its absence is valid per the
	// spec's own conditionality — not a parse error.
	raw := []byte{epd5GSM, 0x01, 0x02, MsgTypePDUSessionEstablishmentRequest}
	req, err := ParseRequest(raw)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if req.PDUSessionType != 0 {
		t.Errorf("PDUSessionType = %d, want 0 (absent)", req.PDUSessionType)
	}
}

func TestParseRequest_RejectsWrongEPD(t *testing.T) {
	raw := []byte{0x7e, 0x01, 0x02, MsgTypePDUSessionEstablishmentRequest}
	if _, err := ParseRequest(raw); err == nil {
		t.Fatal("ParseRequest accepted a non-5GSM Extended Protocol Discriminator, want error")
	}
}

func TestParseRequest_RejectsWrongMessageType(t *testing.T) {
	raw := []byte{epd5GSM, 0x01, 0x02, MsgTypePDUSessionEstablishmentAccept}
	if _, err := ParseRequest(raw); err == nil {
		t.Fatal("ParseRequest accepted an ACCEPT message type, want error")
	}
}

func TestParseRequest_RejectsTooShort(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3} {
		if _, err := ParseRequest(make([]byte, n)); err == nil {
			t.Errorf("ParseRequest(%d zero bytes) accepted, want error", n)
		}
	}
}

// TestBuildAccept_GoldenBytes checks the exact byte layout against a
// hand-computed vector, not a round-trip through this package's own
// decoder (C6/C14 — this package has no Accept decoder, so the check is
// against literal expected bytes).
func TestBuildAccept_GoldenBytes(t *testing.T) {
	got := BuildAccept(0x02, 0x01, [4]byte{10, 45, 0, 7})
	want := []byte{
		epd5GSM, 0x01, 0x02, MsgTypePDUSessionEstablishmentAccept,
		0x91,                     // PDU Session Type IE, tag 0x9 | IPv4(1)
		0x29, 5, 1, 10, 45, 0, 7, // PDU Address IE: type, len, PDUSessionType, IPv4
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("BuildAccept =\n% x\nwant\n% x", got, want)
	}
}

// FuzzParseRequest is this package's C20 coverage — ParseRequest handles
// bytes that ultimately originate from the UE (relayed via AMF -> SBI ->
// this package), untrusted input per this project's standing rule.
func FuzzParseRequest(f *testing.F) {
	f.Add([]byte{epd5GSM, 0x01, 0x02, MsgTypePDUSessionEstablishmentRequest, 0x91})
	f.Add([]byte{epd5GSM, 0x01, 0x02, MsgTypePDUSessionEstablishmentRequest})
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{epd5GSM, 0xff, 0xff, MsgTypePDUSessionEstablishmentRequest, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseRequest(data) // must never panic
	})
}
