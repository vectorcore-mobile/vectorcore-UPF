package ie_test

import (
	"bytes"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
)

// TestQFIWireFormat derives the golden vector from TS 29.244 Rel-15
// Table 8.1.2-1 (Type=124) and TS 38.415 Rel-15 §5.5.3.3 (6-bit value,
// range 0-63) — see internal/pfcp/ie/n4.go's doc comment for the full
// citation trail. Exercises the full 6-bit range including the boundary
// values and confirms the two spare high bits are masked away rather
// than round-tripped verbatim, per this project's own documented
// encoding convention (not an independently spec-verified bit position).
func TestQFIWireFormat_AllValues(t *testing.T) {
	cases := []struct {
		name    string
		encode  uint8
		wantHi  uint8 // spare bits set on the wire, must not survive decode
		wantVal uint8
	}{
		{"zero", 0, 0, 0},
		{"one", 1, 0, 1},
		{"typical", 9, 0, 9},
		{"max six-bit value", 63, 0, 63},
		{"spare bits set on the wire are masked on decode", 0xFF, 0xC0, 63},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ie.NewQFI(c.encode).Marshal()
			wantByte := (c.encode & 0x3F) // NewQFI itself masks on encode
			want := []byte{0x00, 0x7C, 0x00, 0x01, wantByte}
			if !bytes.Equal(got, want) {
				t.Fatalf("NewQFI(%d).Marshal() = % x, want % x", c.encode, got, want)
			}

			// Decode path: simulate a peer that did NOT mask spare bits on
			// the wire (c.wantHi | c.wantVal), proving QFIValue itself masks
			// on decode too, not just NewQFI on encode.
			raw := c.wantHi | c.wantVal
			decoded, err := (&ie.IE{Type: ie.TypeQFI, Value: []byte{raw}}).QFIValue()
			if err != nil {
				t.Fatalf("QFIValue: %v", err)
			}
			if decoded != c.wantVal {
				t.Fatalf("QFIValue(% x) = %d, want %d (spare bits must be masked)", raw, decoded, c.wantVal)
			}
		})
	}
}

func TestQFIValue_WrongType(t *testing.T) {
	_, err := (&ie.IE{Type: ie.TypeGateStatus, Value: []byte{0x09}}).QFIValue()
	if err == nil {
		t.Fatal("QFIValue on a non-QFI IE: want error, got nil")
	}
}

func TestQFIValue_TooShort(t *testing.T) {
	_, err := (&ie.IE{Type: ie.TypeQFI, Value: []byte{}}).QFIValue()
	if err == nil {
		t.Fatal("QFIValue on an empty-value QFI IE: want error, got nil")
	}
}
