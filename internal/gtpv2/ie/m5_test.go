package ie

import (
	"errors"
	"testing"
)

// TestIMSIValue_Validation (audit M-5): TS 29.274 §8.3 — TBCD digits
// 0-9, filler "1111" only in bits 8-5 of the last octet, at most 15
// digits. Anything else is "Mandatory IE incorrect" for the caller.
func TestIMSIValue_Validation(t *testing.T) {
	for _, c := range []struct {
		v    []byte
		want string
	}{
		{NewIMSI("001010123456789").Value, "001010123456789"}, // 15 digits, odd: filler
		{NewIMSI("00101012345678").Value, "00101012345678"},   // 14 digits, even
	} {
		got, err := (&IE{Type: TypeIMSI, Value: c.v}).IMSIValue()
		if err != nil || got != c.want {
			t.Fatalf("IMSIValue(% x) = %q, %v; want %q", c.v, got, err, c.want)
		}
	}
	for _, bad := range [][]byte{
		{},           // no digits
		{0x10, 0xA0}, // digit 0xA
		{0x0B},       // low nibble 0xB
		{0xF0, 0x21}, // filler not in the last octet
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // 16 digits
	} {
		if v, err := (&IE{Type: TypeIMSI, Value: bad}).IMSIValue(); err == nil {
			t.Fatalf("IMSIValue(% x) = %q accepted", bad, v)
		}
	}
}

// TestAPNValue_Validation (audit M-5): TS 24.008 §10.5.6.1 (1 to 100
// value octets, DNS naming) and RFC 1035 §3.1 (length-prefixed labels of
// at most 63 octets, high bits of the length octet zero).
func TestAPNValue_Validation(t *testing.T) {
	for _, c := range []struct {
		v    []byte
		want string
	}{
		{NewAPN("internet").Value, "internet"},
		{NewAPN("ims.mnc435.mcc311.gprs").Value, "ims.mnc435.mcc311.gprs"},
		{append(NewAPN("internet").Value, 0), "internet"}, // root label
	} {
		got, err := (&IE{Type: TypeAPN, Value: c.v}).APNValue()
		if err != nil || got != c.want {
			t.Fatalf("APNValue(% x) = %q, %v; want %q", c.v, got, err, c.want)
		}
	}
	// 101 octets of well-formed labels (63 + 36): over the TS 24.008 bound
	// only.
	long := append([]byte{63}, make([]byte, 63)...)
	long = append(long, 36)
	long = append(long, make([]byte, 36)...)
	for i := range long {
		if i != 0 && i != 64 {
			long[i] = 'a'
		}
	}
	// A 64-octet label: fits the value, but its length octet has the high
	// bits RFC 1035 §3.1 reserves.
	highBits := append([]byte{0x40}, make([]byte, 64)...)
	for _, bad := range [][]byte{
		{},                    // empty
		{9, 'i', 'n', 't'},    // label runs past the value
		{0, 3, 'i', 'm', 's'}, // empty label before the end
		{0x40, 'a'},           // high bits set
		long,                  // over 100 octets
		highBits,              // length octet 0x40
	} {
		if v, err := (&IE{Type: TypeAPN, Value: bad}).APNValue(); err == nil {
			t.Fatalf("APNValue(% x) = %q accepted", bad, v)
		}
	}
}

// TestParseIEs_InvalidLength (audit M-5): an IE whose Length runs past the
// message names its type and instance (TS 29.274 §7.7.7).
func TestParseIEs_InvalidLength(t *testing.T) {
	_, err := ParseIEs([]byte{TypeIMSI, 0x00, 0x08, 0x00, 0x01, 0x10, TypeAPN, 0x00, 0x09, 0x03, 'a'})
	var bad *InvalidLengthError
	if err == nil || !errors.As(err, &bad) {
		t.Fatalf("err = %v, want an InvalidLengthError", err)
	}
	if bad.Type != TypeIMSI || bad.Instance != 0 {
		t.Fatalf("offending IE type %d instance %d, want IMSI instance 0", bad.Type, bad.Instance)
	}
	_, err = ParseIEs([]byte{TypeAPN, 0x00, 0x09, 0x03, 'a'})
	if !errors.As(err, &bad) || bad.Type != TypeAPN || bad.Instance != 3 {
		t.Fatalf("err = %v, want APN instance 3", err)
	}
}

func FuzzIMSIAndAPNValue(f *testing.F) {
	f.Add(NewIMSI("001010123456789").Value)
	f.Add(NewAPN("ims.mnc435.mcc311.gprs").Value)
	f.Add([]byte{0x40, 'a'})
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, err := (&IE{Type: TypeIMSI, Value: b}).IMSIValue(); err == nil && (len(v) == 0 || len(v) > 15) {
			t.Fatalf("IMSI %q accepted", v)
		}
		_, _ = (&IE{Type: TypeAPN, Value: b}).APNValue()
	})
}
