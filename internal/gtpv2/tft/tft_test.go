package tft

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"
)

// Golden vectors are built by hand from TS 24.008 Rel-15 Figure
// 10.5.144/10.5.144a/10.5.144b and Table 10.5.162, not from Encode's
// output (rule C14):
//   - octet 3: TFT operation code (bits 8-6) | E bit (bit 5) | number of
//     packet filters (bits 4-1);
//   - each packet filter: spare (bits 8-7) | direction (bits 6-5) |
//     identifier (bits 4-1); evaluation precedence; contents length;
//     contents (component type octet + fixed-length value).

// goldenCreate: "0 0 1 Create new TFT", one filter: identifier 1, "01 -
// downlink only", precedence 1, "Protocol identifier/Next header type"
// (0x30) 17, "Single remote port type" (0x50) 5060.
var goldenCreate = []byte{
	0x21,             // op 001, E 0, 1 filter
	0x11, 0x01, 0x05, // spare 00 | dir 01 | id 0001; precedence 1; length 5
	0x30, 17,
	0x50, 0x13, 0xC4,
}

// goldenAdd: "0 1 1 Add packet filters to existing TFT", two filters.
var goldenAdd = []byte{
	0x62, // op 011, E 0, 2 filters
	// id 2, "11 - bidirectional", precedence 0x10, 16 octets (9 + 2 + 5):
	0x32, 0x10, 16,
	0x10, 198, 51, 100, 0, 0xFF, 0xFF, 0xFF, 0x00, // IPv4 remote address 198.51.100.0 mask 255.255.255.0
	0x30, 17, // protocol 17
	0x41, 0x9C, 0x40, 0x9C, 0x4F, // local port range 40000-40015
	// id 3, "10 - uplink only", precedence 0x11, 40 octets (33 + 2 + 5):
	0x23, 0x11, 40,
	0x20, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // IPv6 remote address 2001:db8::
	0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // mask /32
	0x30, 6, // protocol 6
	0x51, 0x1F, 0x90, 0x1F, 0x9A, // remote port range 8080-8090
}

// goldenDelete: "1 0 1 Delete packet filters from existing TFT", Figure
// 10.5.144a: identifiers 2 and 3, spare high nibble.
var goldenDelete = []byte{0xA2, 0x02, 0x03}

var addFilters = []Filter{
	{ID: 2, Direction: DirectionBidirection, Precedence: 0x10, HasProtocol: true, Protocol: 17,
		Remote: netip.MustParsePrefix("198.51.100.0/24"), LocalPortLo: 40000, LocalPortHi: 40015},
	{ID: 3, Direction: DirectionUplink, Precedence: 0x11, HasProtocol: true, Protocol: 6,
		Remote: netip.MustParsePrefix("2001:db8::/32"), RemotePortLo: 8080, RemotePortHi: 8090},
}

func TestMarshal_GoldenVector(t *testing.T) {
	got, err := Marshal(Filter{Direction: DirectionDownlink, Precedence: 1, HasProtocol: true, Protocol: 17, HasRemotePort: true, RemotePort: 5060})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, goldenCreate) {
		t.Fatalf("Marshal = % x, want % x", got, goldenCreate)
	}
}

func TestEncode_AddGoldenVector(t *testing.T) {
	got, err := Encode(OpAddFilters, addFilters)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, goldenAdd) {
		t.Fatalf("Encode(add) =\n% x\nwant\n% x", got, goldenAdd)
	}
}

func TestEncodeDelete_GoldenVector(t *testing.T) {
	got, err := EncodeDelete([]uint8{2, 3})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, goldenDelete) {
		t.Fatalf("EncodeDelete = % x, want % x", got, goldenDelete)
	}
}

// TestDirectionBits (audit F-18): every direction value lands in bits 6-5
// of the identifier/direction octet, never in the spare bits 8-7.
func TestDirectionBits(t *testing.T) {
	for dir, want := range map[uint8]byte{DirectionPreRel7: 0x05, DirectionDownlink: 0x15, DirectionUplink: 0x25, DirectionBidirection: 0x35} {
		v, err := Marshal(Filter{ID: 5, Direction: dir, HasProtocol: true, Protocol: 17})
		if err != nil {
			t.Fatal(err)
		}
		if v[1] != want {
			t.Errorf("direction %d: octet 4 = %#02x, want %#02x", dir, v[1], want)
		}
		f, err := Parse(v)
		if err != nil || f.Direction != dir {
			t.Errorf("direction %d: parsed %d (%v)", dir, f.Direction, err)
		}
	}
}

func TestDecode_Golden(t *testing.T) {
	got, err := Decode(goldenAdd)
	if err != nil {
		t.Fatal(err)
	}
	if got.Op != OpAddFilters || !reflect.DeepEqual(got.Filters, addFilters) {
		t.Fatalf("Decode(add) = %+v, want %+v", got, addFilters)
	}
	del, err := Decode(goldenDelete)
	if err != nil || del.Op != OpDeleteFilters || !reflect.DeepEqual(del.IDs, []uint8{2, 3}) {
		t.Fatalf("Decode(delete) = %+v, %v", del, err)
	}
	f, err := Parse(goldenCreate)
	if err != nil || !f.HasProtocol || f.Protocol != 17 || !f.HasRemotePort || f.RemotePort != 5060 || f.Direction != DirectionDownlink {
		t.Fatalf("Parse(create) = %+v, %v", f, err)
	}
}

func TestEncode_Rejects(t *testing.T) {
	sixteen := make([]Filter, 16)
	for i := range sixteen {
		sixteen[i] = Filter{ID: uint8(i%15 + 1), HasProtocol: true, Protocol: 17}
	}
	cases := map[string]func() error{
		"no components":     func() error { _, err := Marshal(Filter{}); return err },
		"16 filters":        func() error { _, err := Encode(OpCreateNewTFT, sixteen); return err },
		"no filters":        func() error { _, err := Encode(OpAddFilters, nil); return err },
		"identifier 0":      func() error { _, err := Encode(OpAddFilters, []Filter{{HasProtocol: true}}); return err },
		"identifier 16":     func() error { _, err := Encode(OpAddFilters, []Filter{{ID: 16, HasProtocol: true}}); return err },
		"repeated id":       func() error { _, err := Encode(OpAddFilters, []Filter{addFilters[0], addFilters[0]}); return err },
		"delete op":         func() error { _, err := Encode(OpDeleteFilters, addFilters); return err },
		"delete none":       func() error { _, err := EncodeDelete(nil); return err },
		"delete identifier": func() error { _, err := EncodeDelete([]uint8{0}); return err },
	}
	for name, fn := range cases {
		if fn() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecode_Rejects(t *testing.T) {
	cases := map[string][]byte{
		"empty":                {},
		"E bit":                {0x31, 0x11, 0x01, 0x02, 0x30, 17},
		"reserved op":          {0xE1, 0x11, 0x01, 0x02, 0x30, 17},
		"create no filters":    {0x20},
		"delete existing w/ n": {0x41, 0x01},
		"truncated filter":     {0x21, 0x11, 0x01},
		"truncated contents":   {0x21, 0x11, 0x01, 0x05, 0x30, 17},
		"unknown component":    {0x21, 0x11, 0x01, 0x02, 0xFF, 0},
		"empty contents":       {0x21, 0x11, 0x01, 0x00},
		"repeated component":   {0x21, 0x11, 0x01, 0x04, 0x30, 17, 0x30, 6},
		"two remote ports":     {0x21, 0x11, 0x01, 0x08, 0x50, 0, 1, 0x51, 0, 2, 0, 3},
		"holey mask":           {0x21, 0x11, 0x01, 0x09, 0x10, 10, 0, 0, 0, 0xFF, 0x00, 0xFF, 0x00},
		"truncated component":  {0x21, 0x11, 0x01, 0x02, 0x50, 0},
		"trailing octets":      {0x21, 0x11, 0x01, 0x03, 0x50, 0, 1, 0x30},
		"delete short":         {0xA3, 0x01},
		"inverted range":       {0x21, 0x11, 0x01, 0x05, 0x41, 0x00, 0x10, 0x00, 0x01},
		"port 0":               {0x21, 0x11, 0x01, 0x03, 0x40, 0x00, 0x00},
	}
	for name, v := range cases {
		if _, err := Decode(v); err == nil {
			t.Errorf("%s: accepted % x", name, v)
		}
	}
	if _, err := Parse(goldenAdd); err == nil {
		t.Error("Parse accepted an add operation")
	}
}

// TestDecode_NoOpForms: "Delete existing TFT", "Ignore this IE" and "No
// TFT operation" carry no filters.
func TestDecode_NoOpForms(t *testing.T) {
	for _, v := range [][]byte{{0x40}, {0x00}, {0xC0}} {
		if _, err := Decode(v); err != nil {
			t.Errorf("% x: %v", v, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range [][]byte{goldenCreate, goldenAdd, goldenDelete, {0x40}, {0x21, 0x11, 0x01, 0x09, 0x10, 10, 0, 0, 0, 0xFF, 0x00, 0xFF, 0x00}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := Decode(b)
		if err != nil || (got.Op != OpCreateNewTFT && got.Op != OpAddFilters) || len(got.Filters) == 0 {
			return
		}
		for i := range got.Filters {
			if got.Filters[i].ID == 0 {
				return // identifier 0 decodes but Encode refuses it
			}
		}
		// A decodable create/add TFT re-encodes to something that decodes
		// to the same filters.
		v, err := Encode(got.Op, got.Filters)
		if err != nil {
			return // e.g. repeated identifiers, which Decode does not police
		}
		again, err := Decode(v)
		if err != nil || !reflect.DeepEqual(again.Filters, got.Filters) {
			t.Fatalf("re-encode of %+v gave %+v (%v)", got.Filters, again.Filters, err)
		}
	})
}

func FuzzParse(f *testing.F) {
	for _, s := range [][]byte{goldenCreate, goldenAdd, goldenDelete} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = Parse(b)
	})
}
