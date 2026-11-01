package ie_test

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/gtpv2/ie"
)

// Wire tests derived directly from the spec figures/tables extracted into
// docs/compliance/phase2-s5s8c-session-lifecycle.md — byte values are
// re-derived from the octet tables, not from round-tripping the encoder
// (rule C6/C14).

func TestCauseWire_6Octet(t *testing.T) {
	// §8.4 Figure 8.4-1: n=2 -> 6 octets. Type=2, Length=2, octet4=spare|inst,
	// octet5=cause value, octet6=spare(5)|PCE|BCE|CS.
	c := ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)
	got := c.Marshal()
	want := []byte{2, 0x00, 0x02, 0x00, 16, 0x00}
	if string(got) != string(want) {
		t.Fatalf("Cause 6-octet wire = % X, want % X", got, want)
	}
}

func TestCauseWire_10Octet_WithOffendingIE(t *testing.T) {
	// §8.4: n=6 -> 10 octets, octets a(n+1)..a(n+4) = offending IE type,
	// length=0 (2 octets), spare|instance.
	offending := &ie.IE{Type: ie.TypeIMSI, Instance: 0}
	c := ie.NewCause(ie.CauseMandatoryIEMissing, 0, 0, 0, offending)
	got := c.Marshal()
	want := []byte{2, 0x00, 0x06, 0x00, 70, 0x00, ie.TypeIMSI, 0, 0, 0x00}
	if string(got) != string(want) {
		t.Fatalf("Cause 10-octet wire = % X, want % X", got, want)
	}
}

// C17: exhaustive flag-bit states for the Cause IE's CS/BCE/PCE bits —
// not just the states this phase happens to send (which are all 0).
func TestCauseWire_FlagBits_AllStates(t *testing.T) {
	cases := []struct {
		name         string
		pce, bce, cs uint8
		wantFlags    byte
	}{
		{"all zero", 0, 0, 0, 0x00},
		{"CS=1 only", 0, 0, 1, 0x01},
		{"BCE=1 only", 0, 1, 0, 0x02},
		{"PCE=1 only", 1, 0, 0, 0x04},
		{"all set", 1, 1, 1, 0x07},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := ie.NewCause(16, tc.pce, tc.bce, tc.cs, nil)
			if c.Value[1] != tc.wantFlags {
				t.Fatalf("flags byte = 0x%02X, want 0x%02X", c.Value[1], tc.wantFlags)
			}
		})
	}
}

func TestFTEIDWire_V4(t *testing.T) {
	// §8.22: octet1 flags(V4=0x80|iftype), octets2-5 TEID, octets6-9 IPv4.
	addr := netip.MustParseAddr("192.0.2.1")
	f := ie.NewFTEID(2, ie.IFTypeS5S8UPGW, 0x11223344, addr)
	got := f.Marshal()
	want := []byte{
		ie.TypeFTEID, 0x00, 0x09, 0x02, // type, length=9, spare|inst=2
		0x80 | ie.IFTypeS5S8UPGW, 0x11, 0x22, 0x33, 0x44, // flags, TEID
		192, 0, 2, 1, // IPv4
	}
	if string(got) != string(want) {
		t.Fatalf("F-TEID wire = % X, want % X", got, want)
	}
}

// TestFTEIDWire_S2b (Stage D Phase 11) proves the new S2b Interface Type
// values (TS 29.274 Rel-15 §8.22, quoted in session.go's own constant
// block) encode correctly on the wire — same golden-byte pattern as
// TestFTEIDWire_V4, C6/C14.
func TestFTEIDWire_S2b(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.7")
	cases := []struct {
		name    string
		iftype  uint8
		instify uint8
	}{
		{"ePDG GTP-C", ie.IFTypeS2BePDGGTPC, 0},
		{"ePDG GTP-U", ie.IFTypeS2BePDGGTPU, 2},
		{"PGW GTP-C", ie.IFTypeS2BPGWGTPC, 1},
		{"PGW GTP-U", ie.IFTypeS2BPGWGTPU, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := ie.NewFTEID(tc.instify, tc.iftype, 0xAABBCCDD, addr)
			got := f.Marshal()
			want := []byte{
				ie.TypeFTEID, 0x00, 0x09, tc.instify,
				0x80 | tc.iftype, 0xAA, 0xBB, 0xCC, 0xDD,
				198, 51, 100, 7,
			}
			if string(got) != string(want) {
				t.Fatalf("F-TEID wire = % X, want % X", got, want)
			}
			v, err := f.FTEIDValue()
			if err != nil || v.IntfType != tc.iftype {
				t.Fatalf("FTEIDValue: %+v, %v, want IntfType=%d", v, err, tc.iftype)
			}
		})
	}
}

func TestFTEIDValue_RejectsShortV4(t *testing.T) {
	// V4 bit set but only 5 value bytes present (no IPv4 octets) must be
	// rejected, not read out-of-bounds or silently zero-filled.
	i := &ie.IE{Type: ie.TypeFTEID, Value: []byte{0x80 | ie.IFTypeS5S8CPGW, 0, 0, 0, 1}}
	if _, err := i.FTEIDValue(); err == nil {
		t.Fatal("expected error for truncated V4 F-TEID, got nil")
	}
}

func TestPAAWire_IPv4(t *testing.T) {
	addr := netip.MustParseAddr("10.45.0.7")
	p := ie.NewPAA(ie.PDNTypeIPv4, addr)
	got := p.Marshal()
	want := []byte{ie.TypePAA, 0x00, 0x05, 0x00, ie.PDNTypeIPv4, 10, 45, 0, 7}
	if string(got) != string(want) {
		t.Fatalf("PAA wire = % X, want % X", got, want)
	}
}

// TestPAAWire_IPv6 derives the golden vector from TS 29.274 Rel-15 §8.14
// Table 8.14-1: octet5=PDNType(IPv6=2), octet6=Prefix Length (fixed /64
// per the table's own NOTE), octets7-22=IPv6 Prefix+IID (16 bytes).
func TestPAAWire_IPv6(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:45::/64")
	p := ie.NewPAAIPv6(prefix)
	got := p.Marshal()
	want := []byte{ie.TypePAA, 0x00, 18, 0x00, ie.PDNTypeIPv6, 64}
	addr16 := prefix.Addr().As16()
	want = append(want, addr16[:]...)
	if string(got) != string(want) {
		t.Fatalf("PAA IPv6 wire = % X, want % X", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypePAA, Value: got[4:]}).PAAValue()
	if err != nil || decoded.PDNType != ie.PDNTypeIPv6 || decoded.IPv6PrefixBits != 64 || decoded.IPv6 != prefix.Addr() {
		t.Fatalf("PAAValue = %+v err=%v", decoded, err)
	}
}

// TestPAAWire_IPv4v6 derives the golden vector from TS 29.274 Rel-15
// §8.14 Table 8.14-1's IPv4v6 case: octet5=PDNType(3), octet6=Prefix
// Length, octets7-22=IPv6, octets23-26=IPv4 — IPv6 before IPv4 (the
// reverse of PFCP's UE IP Address IE field order).
func TestPAAWire_IPv4v6(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:45::/64")
	v4 := netip.MustParseAddr("10.45.0.7")
	p := ie.NewPAAIPv4v6(prefix, v4)
	got := p.Marshal()
	want := []byte{ie.TypePAA, 0x00, 22, 0x00, ie.PDNTypeIPv4v6, 64}
	addr16 := prefix.Addr().As16()
	want = append(want, addr16[:]...)
	want = append(want, 10, 45, 0, 7)
	if string(got) != string(want) {
		t.Fatalf("PAA IPv4v6 wire = % X, want % X", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypePAA, Value: got[4:]}).PAAValue()
	if err != nil || decoded.PDNType != ie.PDNTypeIPv4v6 || decoded.IPv6 != prefix.Addr() || decoded.IPv4 != v4 {
		t.Fatalf("PAAValue = %+v err=%v", decoded, err)
	}
}

func TestPDNTypeWire(t *testing.T) {
	p := ie.NewPDNType(ie.PDNTypeIPv4)
	got := p.Marshal()
	want := []byte{ie.TypePDNType, 0x00, 0x01, 0x00, 1}
	if string(got) != string(want) {
		t.Fatalf("PDN Type wire = % X, want % X", got, want)
	}
}

// C17: every PDN Type value this phase must recognize (to reject
// everything but IPv4), per Table 8.34-1/8.14-1.
func TestPDNTypeValue_AllStates(t *testing.T) {
	cases := []struct {
		val  uint8
		want uint8
	}{
		{1, ie.PDNTypeIPv4},
		{2, ie.PDNTypeIPv6},
		{3, ie.PDNTypeIPv4v6},
		{4, ie.PDNTypeNonIP},
	}
	for _, tc := range cases {
		i := &ie.IE{Type: ie.TypePDNType, Value: []byte{tc.val}}
		got, err := i.PDNTypeValue()
		if err != nil {
			t.Fatalf("PDNTypeValue(%d): %v", tc.val, err)
		}
		if got != tc.want {
			t.Fatalf("PDNTypeValue(%d) = %d, want %d", tc.val, got, tc.want)
		}
	}
}

func TestBearerQoSWire(t *testing.T) {
	// §8.15 Figure 8.15-1: octet5 bit7=PCI,bits6-3=PL,bit1=PVI; octet6=QCI;
	// then 4x 5-octet (40-bit) MBR/GBR fields.
	q := ie.NewBearerQoS(1, 15, 1, 9, 1000, 2000, 0, 0)
	got := q.Marshal()
	if len(got) != 4+22 {
		t.Fatalf("Bearer QoS wire length = %d, want 26", len(got))
	}
	octet5 := got[4]
	wantOctet5 := byte((1 << 6) | (15 << 2) | 1) // PCI=1,PL=15,PVI=1
	if octet5 != wantOctet5 {
		t.Fatalf("Bearer QoS octet5 = 0x%02X, want 0x%02X", octet5, wantOctet5)
	}
	if got[5] != 9 {
		t.Fatalf("Bearer QoS QCI octet = %d, want 9", got[5])
	}
}

// C17: PCI/PVI/PL bit positions individually, not just a combined case.
func TestBearerQoSWire_BitPositions(t *testing.T) {
	cases := []struct {
		name         string
		pci, pl, pvi uint8
		wantOctet5   byte
	}{
		{"PCI=0,PL=0,PVI=0", 0, 0, 0, 0x00},
		{"PCI=1 only", 1, 0, 0, 0x40},
		{"PVI=1 only", 0, 0, 1, 0x01},
		{"PL=0xF only", 0, 0x0F, 0, 0x3C},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := ie.NewBearerQoS(tc.pci, tc.pl, tc.pvi, 9, 0, 0, 0, 0)
			if q.Value[0] != tc.wantOctet5 {
				t.Fatalf("octet5 = 0x%02X, want 0x%02X", q.Value[0], tc.wantOctet5)
			}
		})
	}
}

func TestBearerQoSValue_RoundTrip(t *testing.T) {
	q := ie.NewBearerQoS(1, 5, 0, 8, 100000, 200000, 50000, 60000)
	got, err := q.BearerQoSValue()
	if err != nil {
		t.Fatalf("BearerQoSValue: %v", err)
	}
	if got.PCI != 1 || got.PL != 5 || got.PVI != 0 || got.QCI != 8 {
		t.Fatalf("decoded flags/QCI mismatch: %+v", got)
	}
	if got.MBRUL != 100000 || got.MBRDL != 200000 || got.GBRUL != 50000 || got.GBRDL != 60000 {
		t.Fatalf("decoded bit rates mismatch: %+v", got)
	}
}

func TestAMBRWire(t *testing.T) {
	a := ie.NewAMBR(1000, 2000)
	got := a.Marshal()
	want := []byte{ie.TypeAMBR, 0x00, 0x08, 0x00, 0, 0, 0x03, 0xE8, 0, 0, 0x07, 0xD0}
	if string(got) != string(want) {
		t.Fatalf("AMBR wire = % X, want % X", got, want)
	}
}

func TestBearerContextWire_GroupedRoundTrip(t *testing.T) {
	ebi := ie.NewEBI(5)
	qos := ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)
	bc := ie.NewBearerContext(0, ebi, qos)
	if bc.Type != ie.TypeBearerContext {
		t.Fatalf("Bearer Context type = %d, want %d", bc.Type, ie.TypeBearerContext)
	}
	children, err := bc.ChildIEs()
	if err != nil {
		t.Fatalf("ChildIEs: %v", err)
	}
	if len(children) != 2 {
		t.Fatalf("got %d children, want 2", len(children))
	}
	gotEBI, err := children[0].EBIValue()
	if err != nil || gotEBI != 5 {
		t.Fatalf("child EBI = %d, err=%v, want 5", gotEBI, err)
	}
}

func TestChargingIDWire(t *testing.T) {
	c := ie.NewChargingID(0xDEADBEEF)
	got := c.Marshal()
	want := []byte{ie.TypeChargingID, 0x00, 0x04, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	if string(got) != string(want) {
		t.Fatalf("Charging ID wire = % X, want % X", got, want)
	}
}

func TestEBIValue_Masks4Bits(t *testing.T) {
	i := &ie.IE{Type: ie.TypeEBI, Value: []byte{0xFF}}
	got, err := i.EBIValue()
	if err != nil {
		t.Fatalf("EBIValue: %v", err)
	}
	if got != 0x0F {
		t.Fatalf("EBIValue = 0x%X, want 0x0F (masked)", got)
	}
}

func TestAPNRestrictionWire(t *testing.T) {
	a := ie.NewAPNRestriction(2)
	got := a.Marshal()
	want := []byte{ie.TypeAPNRestriction, 0x00, 0x01, 0x00, 2}
	if string(got) != string(want) {
		t.Fatalf("APN Restriction wire = % X, want % X", got, want)
	}
}

func TestSelectionModeValue_Masks2Bits(t *testing.T) {
	i := &ie.IE{Type: ie.TypeSelectionMode, Value: []byte{0xFF}}
	got, err := i.SelectionModeValue()
	if err != nil {
		t.Fatalf("SelectionModeValue: %v", err)
	}
	if got != 0x03 {
		t.Fatalf("SelectionModeValue = %d, want 3 (masked)", got)
	}
}

func TestAPNEncodeDecode_RoundTrip(t *testing.T) {
	a := ie.NewAPN("internet")
	got, err := a.APNValue()
	if err != nil {
		t.Fatalf("APNValue: %v", err)
	}
	if got != "internet" {
		t.Fatalf("APNValue = %q, want %q", got, "internet")
	}
}

func TestIMSIEncodeDecode_RoundTrip(t *testing.T) {
	i := ie.NewIMSI("001010000000001")
	got, err := i.IMSIValue()
	if err != nil {
		t.Fatalf("IMSIValue: %v", err)
	}
	if got != "001010000000001" {
		t.Fatalf("IMSIValue = %q, want %q", got, "001010000000001")
	}
}

// FuzzParseSessionIEValues seeds the generic ParseIEs fuzzer (defined in
// ie_test.go) with session-phase IE golden vectors so malformed session
// IEs are exercised too. Rule C20.
func FuzzParseSessionIEValues(f *testing.F) {
	f.Add(ie.NewCause(16, 0, 0, 0, nil).Marshal())
	f.Add(ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 1, netip.MustParseAddr("127.0.0.1")).Marshal())
	f.Add(ie.NewPAA(ie.PDNTypeIPv4, netip.MustParseAddr("10.0.0.1")).Marshal())
	f.Add(ie.NewBearerQoS(1, 9, 1, 9, 0, 0, 0, 0).Marshal())
	f.Add(ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)).Marshal())
	f.Add(ie.NewAPN("internet").Marshal())
	f.Add(ie.NewPDNType(1).Marshal())
	f.Fuzz(func(t *testing.T, data []byte) {
		ies, err := ie.ParseIEs(data)
		if err != nil {
			return
		}
		for _, i := range ies {
			// None of these should panic regardless of IE Type/content.
			_, _ = i.CauseValue()
			_, _ = i.FTEIDValue()
			_, _ = i.PAAValue()
			_, _ = i.BearerQoSValue()
			_, _ = i.PDNTypeValue()
			_, _ = i.EBIValue()
			_, _ = i.APNValue()
			_, _ = i.ChildIEs()
		}
	})
}

// TestIndicationHIValue: HI is TS 29.274 Rel-15 Figure 8.12-1 octet 5 bit
// 6 (value octet 0, mask 0x20). Each of the eight octet-5 flags alone, and
// a flag elsewhere in the IE, is checked so a wrong mask is caught (C17);
// an absent IE reads as 0 (§8.12).
func TestIndicationHIValue(t *testing.T) {
	for bit := 0; bit < 8; bit++ {
		v := byte(1) << bit
		got, err := (&ie.IE{Type: ie.TypeIndication, Value: []byte{v, 0, 0}}).IndicationHIValue()
		if err != nil || got != (v == 0x20) {
			t.Errorf("octet 5 = %#02x: HI = %v, %v; want %v", v, got, err, v == 0x20)
		}
	}
	// vectorcore-ePDG before its fix sent 00 00 02: octet 7 bit 2 is ISRAU, not HI.
	if got, _ := (&ie.IE{Type: ie.TypeIndication, Value: []byte{0x00, 0x00, 0x02}}).IndicationHIValue(); got {
		t.Error("octet 7 bit 2 (ISRAU) read as HI")
	}
	if got, err := (*ie.IE)(nil).IndicationHIValue(); got || err != nil {
		t.Errorf("absent Indication IE: HI = %v, %v; want false, nil", got, err)
	}
	if _, err := (&ie.IE{Type: ie.TypeIndication}).IndicationHIValue(); err == nil {
		t.Error("empty Indication IE accepted")
	}
	if _, err := (&ie.IE{Type: ie.TypeEBI, Value: []byte{0x20}}).IndicationHIValue(); err == nil {
		t.Error("non-Indication IE accepted")
	}
}
