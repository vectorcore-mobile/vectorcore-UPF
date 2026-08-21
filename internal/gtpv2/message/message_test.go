package message

import (
	"bytes"
	"errors"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
)

// TestHeaderWireFormat_T0 is a raw-byte wire test derived from TS 29.274
// Rel-15 §5.3 Figure 5.3-1, not from round-tripping MarshalHeader's own
// output (C6/C14). T=0: octets 1-2 flags+type, 3-4 length, 5-7 seq, 8 spare.
func TestHeaderWireFormat_T0(t *testing.T) {
	h := Header{Version: 2, HasTEID: false, MessageType: MsgTypeEchoRequest, SequenceNumber: 0x010203}
	got := MarshalHeader(h, 0)
	// flags: version=2 (bits6-8="010")->0b010_00000=0x40; P=0; T=0 -> 0x40.
	want := []byte{0x40, 0x01, 0x00, 0x04, 0x01, 0x02, 0x03, 0x00}
	if !bytes.Equal(got, want) {
		t.Fatalf("T=0 header = % X, want % X", got, want)
	}
	parsed, _, err := ParseHeader(got)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if parsed.HasTEID || parsed.MP || parsed.SequenceNumber != 0x010203 || parsed.MessageType != MsgTypeEchoRequest {
		t.Fatalf("ParseHeader = %+v", parsed)
	}
}

// TestHeaderWireFormat_T1_MP0 covers T=1 with P=0 and MP=0 — the
// TEID-bearing header per §5.4/§5.5.1 Figure 5.4-1, MP flag clear (bits
// 8-5 of octet 12 must read back as 0 per "If the MP flag is set to 0 ...
// bits 8 to 5 of octet 12 shall be set to 0").
func TestHeaderWireFormat_T1_MP0(t *testing.T) {
	h := Header{Version: 2, HasTEID: true, MessageType: 32, TEID: 0xAABBCCDD, SequenceNumber: 0x0A0B0C}
	got := MarshalHeader(h, 0)
	// flags: version 0x40 | T(bit4=0x08) = 0x48. P=0, MP=0.
	want := []byte{0x48, 32, 0x00, 0x08, 0xAA, 0xBB, 0xCC, 0xDD, 0x0A, 0x0B, 0x0C, 0x00}
	if !bytes.Equal(got, want) {
		t.Fatalf("T=1 MP=0 header = % X, want % X", got, want)
	}
	parsed, _, err := ParseHeader(got)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if !parsed.HasTEID || parsed.MP || parsed.TEID != 0xAABBCCDD || parsed.SequenceNumber != 0x0A0B0C {
		t.Fatalf("ParseHeader = %+v", parsed)
	}
}

// TestHeaderWireFormat_T1_MP1 covers T=1 with MP=1 — bit 3 of octet 1 set,
// and bits 8-5 of octet 12 carrying the Message Priority value, per
// §5.5.1: "If the MP flag is set to 1, then bits 8 to 5 of octet 12 shall
// indicate the message priority."
func TestHeaderWireFormat_T1_MP1(t *testing.T) {
	h := Header{Version: 2, HasTEID: true, MP: true, MessagePriority: 5, MessageType: 32, TEID: 0x11223344, SequenceNumber: 7}
	got := MarshalHeader(h, 0)
	// flags: 0x40 | T(0x08) | MP(bit3=0x04) = 0x4C. Octet12: priority 5 in bits8-5 -> 5<<4 = 0x50.
	want := []byte{0x4C, 32, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x07, 0x50}
	if !bytes.Equal(got, want) {
		t.Fatalf("T=1 MP=1 header = % X, want % X", got, want)
	}
	parsed, _, err := ParseHeader(got)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if !parsed.MP || parsed.MessagePriority != 5 {
		t.Fatalf("ParseHeader = %+v, want MP=true priority=5", parsed)
	}
}

// TestHeaderWireFormat_PFlag covers the Piggybacking flag (bit 5 of octet
// 1) in both states per §5.1/§5.5.1 (C17: every spec-defined flag state,
// not just the one this phase emits — Phase 1 never sets P=1 itself, but
// a peer could, and ParseHeader must decode it correctly).
func TestHeaderWireFormat_PFlag(t *testing.T) {
	for _, p := range []bool{false, true} {
		h := Header{Version: 2, HasTEID: false, PiggyBacked: p, MessageType: MsgTypeEchoRequest, SequenceNumber: 1}
		got := MarshalHeader(h, 0)
		wantFlag := byte(0x40)
		if p {
			wantFlag |= 0x10
		}
		if got[0] != wantFlag {
			t.Fatalf("P=%v: flags byte = %#x, want %#x", p, got[0], wantFlag)
		}
		parsed, _, err := ParseHeader(got)
		if err != nil {
			t.Fatalf("ParseHeader: %v", err)
		}
		if parsed.PiggyBacked != p {
			t.Fatalf("ParseHeader PiggyBacked = %v, want %v", parsed.PiggyBacked, p)
		}
	}
}

func TestParseHeader_TooShort(t *testing.T) {
	_, _, err := ParseHeader([]byte{0x40, 0x01, 0x00})
	if err == nil {
		t.Fatal("expected error for too-short header")
	}
}

func TestParseHeader_UnsupportedVersion(t *testing.T) {
	// version field = 1 in bits 6-8: 0b001_00000 = 0x20.
	_, _, err := ParseHeader([]byte{0x20, 0x01, 0x00, 0x04, 0, 0, 0, 0})
	var verr *ErrVersionNotSupported
	if !errors.As(err, &verr) {
		t.Fatalf("expected ErrVersionNotSupported, got %v", err)
	}
	if verr.Version != 1 {
		t.Fatalf("Version = %d, want 1", verr.Version)
	}
}

func TestParseHeader_InvalidLength(t *testing.T) {
	// T=0 header declaring length 10 (needs 14 total bytes) but only 8 present.
	raw := []byte{0x40, 0x01, 0x00, 0x0A, 0, 0, 0, 0}
	_, _, err := ParseHeader(raw)
	var lerr *ErrInvalidLength
	if !errors.As(err, &lerr) {
		t.Fatalf("expected ErrInvalidLength, got %v", err)
	}
	if lerr.Hdr.MessageType != MsgTypeEchoRequest {
		t.Fatalf("Hdr.MessageType = %d, want %d", lerr.Hdr.MessageType, MsgTypeEchoRequest)
	}
}

func TestValidateTFlag(t *testing.T) {
	if err := ValidateTFlag(Header{MessageType: MsgTypeEchoRequest, HasTEID: false}); err != nil {
		t.Fatalf("Echo Request T=0 should be valid: %v", err)
	}
	if err := ValidateTFlag(Header{MessageType: MsgTypeEchoRequest, HasTEID: true}); err == nil {
		t.Fatal("Echo Request T=1 should be invalid per §5.3")
	}
	if err := ValidateTFlag(Header{MessageType: 32, HasTEID: true}); err != nil {
		t.Fatalf("session message T=1 should be valid: %v", err)
	}
	if err := ValidateTFlag(Header{MessageType: 32, HasTEID: false}); err == nil {
		t.Fatal("session message T=0 should be invalid per §5.4")
	}
}

// TestEchoRoundTrip_WithRecovery matches Table 7.1.1-1/7.1.2-1's Mandatory
// Recovery IE case.
func TestEchoRoundTrip_WithRecovery(t *testing.T) {
	rc := uint8(9)
	raw, err := MarshalEchoRequest(42, &rc)
	if err != nil {
		t.Fatalf("MarshalEchoRequest: %v", err)
	}
	h, ies, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	req := ParseEchoRequest(h, ies)
	if req.Recovery == nil {
		t.Fatal("expected Recovery IE present")
	}
	v, err := req.Recovery.RecoveryValue()
	if err != nil || v != rc {
		t.Fatalf("RecoveryValue = %d,%v want %d,nil", v, err, rc)
	}

	respRaw, err := MarshalEchoResponse(req, 5)
	if err != nil {
		t.Fatalf("MarshalEchoResponse: %v", err)
	}
	rh, ries, err := Parse(respRaw)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if rh.MessageType != MsgTypeEchoResponse || rh.SequenceNumber != 42 {
		t.Fatalf("response header = %+v", rh)
	}
	resp := ParseEchoResponse(rh, ries)
	if resp.Recovery == nil {
		t.Fatal("Echo Response must always carry Recovery (M per Table 7.1.2-1)")
	}
}

// TestEchoRequest_MissingRecovery_NotRejected: per §7.7.6's Echo Request
// carve-out, a request with no Recovery IE at all must still parse
// successfully (nil Recovery, no error) — this is the exact shape of a
// repeat Echo Request from vectorcore-sgw's s5c client after first
// contact (see docs/compliance/phase1-gtpv2c-wire-layer.md).
func TestEchoRequest_MissingRecovery_NotRejected(t *testing.T) {
	raw, err := MarshalEchoRequest(7, nil)
	if err != nil {
		t.Fatalf("MarshalEchoRequest: %v", err)
	}
	h, ies, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	req := ParseEchoRequest(h, ies)
	if req.Recovery != nil {
		t.Fatalf("expected nil Recovery, got %+v", req.Recovery)
	}
	// Building a response must still work and still include Recovery (M outbound).
	respRaw, err := MarshalEchoResponse(req, 3)
	if err != nil {
		t.Fatalf("MarshalEchoResponse: %v", err)
	}
	rh, ries, err := Parse(respRaw)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	resp := ParseEchoResponse(rh, ries)
	if resp.Recovery == nil {
		t.Fatal("Echo Response must include Recovery even when the request omitted it")
	}
}

func TestResponseTypeFor(t *testing.T) {
	got, ok := ResponseTypeFor(MsgTypeEchoRequest)
	if !ok || got != MsgTypeEchoResponse {
		t.Fatalf("ResponseTypeFor(EchoRequest) = %d,%v want %d,true", got, ok, MsgTypeEchoResponse)
	}
	// 99 = Delete Bearer Request, implemented as of Stage B Phase 8.
	if got, ok := ResponseTypeFor(99); !ok || got != MsgTypeDeleteBearerResponse {
		t.Fatalf("ResponseTypeFor(99) = %d,%v want %d,true", got, ok, MsgTypeDeleteBearerResponse)
	}
	if _, ok := ResponseTypeFor(200); ok {
		t.Fatal("ResponseTypeFor(200) should be (0,false) — genuinely unimplemented message type")
	}
}

// golden wire vectors reused by FuzzParseHeader / FuzzParseIEs (via ie package's own fuzz) below.
var goldenEchoRequest = func() []byte {
	rc := uint8(1)
	raw, _ := MarshalEchoRequest(1, &rc)
	return raw
}()

// FuzzParseHeader seeds from this phase's golden wire vectors (C20).
// ParseHeader must never panic on untrusted input; error returns are
// acceptable.
func FuzzParseHeader(f *testing.F) {
	f.Add(goldenEchoRequest)
	f.Add([]byte{0x40, 0x01, 0x00, 0x04, 0, 0, 0, 0})              // T=0 minimal
	f.Add([]byte{0x48, 32, 0x00, 0x08, 1, 2, 3, 4, 0, 0, 1, 0})    // T=1 minimal
	f.Add([]byte{0x4C, 32, 0x00, 0x08, 1, 2, 3, 4, 0, 0, 1, 0x50}) // T=1 MP=1
	f.Add([]byte{0x20, 0x01, 0x00, 0x04, 0, 0, 0, 0})              // bad version
	f.Add([]byte{0x40, 0x01, 0x00, 0xFF, 0, 0, 0, 0})              // declared length way too big
	f.Add([]byte{})                                                // empty
	f.Add([]byte{0x40})                                            // one byte
	f.Fuzz(func(t *testing.T, data []byte) {
		h, body, err := ParseHeader(data)
		if err != nil {
			return
		}
		_, _ = ie.ParseIEs(body)
		_ = MarshalHeader(h, len(body))
	})
}
