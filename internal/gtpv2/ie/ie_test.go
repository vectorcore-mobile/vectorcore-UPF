package ie

import (
	"bytes"
	"testing"
)

// TestRecoveryWireFormat is a raw-byte wire test derived from TS 29.274
// Rel-15 Figure 8.5-1, not from calling Marshal and asserting round-trip
// (C6/C14): Type=3, Length=1, Instance=0, Value=restart counter.
func TestRecoveryWireFormat(t *testing.T) {
	cases := []struct {
		name    string
		counter uint8
		want    []byte
	}{
		{"counter zero", 0x00, []byte{0x03, 0x00, 0x01, 0x00, 0x00}},
		{"counter mid", 0x2A, []byte{0x03, 0x00, 0x01, 0x00, 0x2A}},
		{"counter max", 0xFF, []byte{0x03, 0x00, 0x01, 0x00, 0xFF}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := NewRecovery(c.counter).Marshal()
			if !bytes.Equal(got, c.want) {
				t.Fatalf("Marshal() = % X, want % X", got, c.want)
			}
		})
	}
}

// TestRecoveryWireFormat_NonZeroInstance covers the Instance nibble, which
// Figure 8.5-1 places in the low nibble of octet 4 alongside a spare high
// nibble — Recovery in Echo Request/Response always uses Instance 0 per
// Table 7.1.1-1/7.1.2-1, but the generic IE framework must encode/decode
// instance correctly for later phases (grouped IEs use non-zero
// instances), so this is tested here at the framework level (C17).
func TestRecoveryWireFormat_NonZeroInstance(t *testing.T) {
	i := &IE{Type: TypeRecovery, Instance: 0x0F, Value: []byte{0x07}}
	got := i.Marshal()
	want := []byte{0x03, 0x00, 0x01, 0x0F, 0x07}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal() = % X, want % X", got, want)
	}
	parsed, err := ParseIEs(got)
	if err != nil {
		t.Fatalf("ParseIEs: %v", err)
	}
	if len(parsed) != 1 || parsed[0].Instance != 0x0F {
		t.Fatalf("ParseIEs instance = %+v, want instance 0x0F", parsed)
	}
}

// TestRecoveryWireFormat_SpareNibbleIgnored: the high nibble of octet 4 is
// spare per §8.2.1 ("Instance: ... differentiate amongst different
// parameters"; the general TLIV figure marks the high nibble spare). A
// receiver must mask it off rather than let garbage in the spare bits leak
// into the parsed instance value.
func TestRecoveryWireFormat_SpareNibbleIgnored(t *testing.T) {
	raw := []byte{0x03, 0x00, 0x01, 0xF3, 0x09} // spare nibble = 0xF (garbage), instance = 3
	parsed, err := ParseIEs(raw)
	if err != nil {
		t.Fatalf("ParseIEs: %v", err)
	}
	if len(parsed) != 1 || parsed[0].Instance != 0x03 {
		t.Fatalf("ParseIEs instance = %+v, want instance 0x03 (spare nibble masked)", parsed)
	}
}

func TestParseIEs_MultipleAndRoundTrip(t *testing.T) {
	in := []*IE{NewRecovery(1), NewRecovery(2)}
	var raw []byte
	for _, i := range in {
		raw = append(raw, i.Marshal()...)
	}
	got, err := ParseIEs(raw)
	if err != nil {
		t.Fatalf("ParseIEs: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ParseIEs len = %d, want 2", len(got))
	}
	v0, _ := got[0].RecoveryValue()
	v1, _ := got[1].RecoveryValue()
	if v0 != 1 || v1 != 2 {
		t.Fatalf("RecoveryValue = %d,%d want 1,2", v0, v1)
	}
}

func TestParseIEs_TruncatedHeader(t *testing.T) {
	_, err := ParseIEs([]byte{0x03, 0x00})
	if err == nil {
		t.Fatal("expected error for truncated IE header")
	}
}

func TestParseIEs_TruncatedValue(t *testing.T) {
	_, err := ParseIEs([]byte{0x03, 0x00, 0x05, 0x00, 0x01}) // declares length 5, only 1 byte present
	if err == nil {
		t.Fatal("expected error for truncated IE value")
	}
}

func TestParseIEs_Empty(t *testing.T) {
	got, err := ParseIEs(nil)
	if err != nil {
		t.Fatalf("ParseIEs(nil): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ParseIEs(nil) = %+v, want empty", got)
	}
}

func TestFindFirstAndInstance(t *testing.T) {
	ies := []*IE{
		{Type: TypeRecovery, Instance: 0, Value: []byte{1}},
		{Type: TypeRecovery, Instance: 1, Value: []byte{2}},
	}
	if got := FindFirst(ies, TypeRecovery); got == nil || got.Value[0] != 1 {
		t.Fatalf("FindFirst = %+v, want instance 0 value 1", got)
	}
	if got := FindInstance(ies, TypeRecovery, 1); got == nil || got.Value[0] != 2 {
		t.Fatalf("FindInstance(1) = %+v, want instance 1 value 2", got)
	}
	if got := FindInstance(ies, TypeRecovery, 2); got != nil {
		t.Fatalf("FindInstance(2) = %+v, want nil", got)
	}
}

func TestRecoveryValue_WrongType(t *testing.T) {
	i := &IE{Type: 99, Value: []byte{1}}
	if _, err := i.RecoveryValue(); err == nil {
		t.Fatal("expected error for wrong IE type")
	}
}

func TestRecoveryValue_TooShort(t *testing.T) {
	i := &IE{Type: TypeRecovery, Value: nil}
	if _, err := i.RecoveryValue(); err == nil {
		t.Fatal("expected error for empty Recovery value")
	}
}

// FuzzParseIEs seeds from this phase's golden wire vectors (C20). ParseIEs
// must never panic on untrusted input; error returns are acceptable.
func FuzzParseIEs(f *testing.F) {
	f.Add([]byte{0x03, 0x00, 0x01, 0x00, 0x2A})                               // valid Recovery IE
	f.Add([]byte{0x03, 0x00, 0x01, 0x0F, 0x07})                               // valid, non-zero instance
	f.Add([]byte{0x03, 0x00, 0x01, 0x00, 0x01, 0x03, 0x00, 0x01, 0x00, 0x02}) // two IEs
	f.Add([]byte{0x03, 0x00})                                                 // truncated header
	f.Add([]byte{0x03, 0x00, 0x05, 0x00, 0x01})                               // truncated value
	f.Add([]byte{})                                                           // empty
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})                                     // garbage type, huge declared length
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseIEs(data)
	})
}
