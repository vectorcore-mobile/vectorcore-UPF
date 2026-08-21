package tft

import (
	"bytes"
	"testing"
)

// TestMarshal_GoldenVector checks raw bytes against TS 24.008 Rel-15
// Figure 10.5.144b/Table 10.5.162 by hand-construction (C6/C14 — not
// derived from the encoder's own output): protocol=UDP(17), remote
// port=5060 (SIP), downlink direction, precedence=1.
//
//	Octet 3: op=001(create new TFT) << 5 | E=0 | numFilters=1 = 0b00100001 = 0x21
//	Octet 4 (filter hdr): spare(00) | direction=01(downlink) << 5 | id=1 = 0b00100001 = 0x21
//	Octet 5: precedence = 1
//	Octet 6: contents length = 2(type+proto) + 3(type+port16) = 5
//	Octet 7: component type 0x30 (Protocol identifier)
//	Octet 8: 17 (UDP)
//	Octet 9: component type 0x50 (Single remote port)
//	Octet 10-11: 0x13 0xC4 (5060)
func TestMarshal_GoldenVector(t *testing.T) {
	got, err := Marshal(Filter{
		Direction:     DirectionDownlink,
		Precedence:    1,
		HasProtocol:   true,
		Protocol:      17,
		HasRemotePort: true,
		RemotePort:    5060,
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := []byte{0x21, 0x21, 0x01, 0x05, 0x30, 17, 0x50, 0x13, 0xC4}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal golden vector mismatch:\n got  % X\n want % X", got, want)
	}
}

func TestParse_RoundTrip(t *testing.T) {
	cases := []Filter{
		{Direction: DirectionDownlink, Precedence: 1, HasProtocol: true, Protocol: 17, HasRemotePort: true, RemotePort: 5060},
		{Direction: DirectionUplink, Precedence: 5, HasProtocol: true, Protocol: 6},
		{Direction: DirectionBidirection, Precedence: 0, HasRemotePort: true, RemotePort: 443},
		{Direction: DirectionPreRel7, Precedence: 255, HasProtocol: true, Protocol: 132, HasRemotePort: true, RemotePort: 65535},
	}
	for _, c := range cases {
		b, err := Marshal(c)
		if err != nil {
			t.Fatalf("Marshal(%+v): %v", c, err)
		}
		got, err := Parse(b)
		if err != nil {
			t.Fatalf("Parse(Marshal(%+v)): %v", c, err)
		}
		if got != c {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", got, c)
		}
	}
}

func TestMarshal_EmptyFilterRejected(t *testing.T) {
	if _, err := Marshal(Filter{Direction: DirectionDownlink}); err == nil {
		t.Fatal("expected error for filter with no components")
	}
}

func TestParse_RejectsUnsupportedOpCode(t *testing.T) {
	// op=010 (delete existing TFT) << 5 | E=0 | numFilters=0
	b := []byte{0x40, 0, 0, 0}
	if _, err := Parse(b); err == nil {
		t.Fatal("expected error for unsupported TFT operation code")
	}
}

func TestParse_RejectsParametersList(t *testing.T) {
	// op=001 | E=1 (bit5 set) | numFilters=1
	b := []byte{0x31, 0x21, 0x01, 0x02, 0x30, 17}
	if _, err := Parse(b); err == nil {
		t.Fatal("expected error when E bit indicates a parameters list")
	}
}

func TestParse_RejectsMultipleFilters(t *testing.T) {
	// op=001 | E=0 | numFilters=2
	b := []byte{0x22, 0x21, 0x01, 0x02, 0x30, 17}
	if _, err := Parse(b); err == nil {
		t.Fatal("expected error for numFilters != 1")
	}
}

func TestParse_RejectsUnknownComponent(t *testing.T) {
	b := []byte{0x21, 0x21, 0x01, 0x02, 0xFF, 0}
	if _, err := Parse(b); err == nil {
		t.Fatal("expected error for unrecognized packet filter component type")
	}
}

func TestParse_TruncatedInputsDoNotPanic(t *testing.T) {
	inputs := [][]byte{
		nil,
		{},
		{0x21},
		{0x21, 0x21},
		{0x21, 0x21, 0x01},
		{0x21, 0x21, 0x01, 0x05},             // declares 5 content bytes, has 0
		{0x21, 0x21, 0x01, 0x01, 0x30},       // protocol component truncated
		{0x21, 0x21, 0x01, 0x02, 0x50, 0x00}, // remote port component truncated
	}
	for _, in := range inputs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Parse(% X) panicked: %v", in, r)
				}
			}()
			_, _ = Parse(in)
		}()
	}
}

// FuzzParse seeds from this file's golden vectors and known-bad inputs
// per C20.
func FuzzParse(f *testing.F) {
	seeds := [][]byte{
		{0x21, 0x21, 0x01, 0x05, 0x30, 17, 0x50, 0x13, 0xC4},
		{0x22, 0x21, 0x01, 0x02, 0x30, 17, 0x50, 0x00, 0x00},
		nil,
		{},
		{0x21},
		{0x21, 0x21, 0x01, 0x05},
		{0x40, 0, 0, 0},
		{0x31, 0x21, 0x01, 0x02, 0x30, 17},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Parse panicked on % X: %v", data, r)
			}
		}()
		_, _ = Parse(data)
	})
}
