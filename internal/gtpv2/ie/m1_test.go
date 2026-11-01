package ie_test

import (
	"bytes"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
)

// Audit M-1: Secondary RAT Usage Data Report, TS 29.274 Rel-15 Figure
// 8.132-1. The golden vector is written octet by octet from the figure,
// not from the encoder:
//
//	1      Type = 201                     0xC9
//	2-3    Length = 27                    0x00 0x1B
//	4      Spare | Instance 0             0x00
//	5      Spare | IRSGW=0 | IRPGW=1      0x01
//	6      Secondary RAT Type NR (0)      0x00
//	7      Spare | EBI 5                  0x05
//	8-11   Start timestamp                0xE8 0x00 0x00 0x00
//	12-15  End timestamp (+60 s)          0xE8 0x00 0x00 0x3C
//	16-23  Usage Data DL = 4096           0x00 .. 0x10 0x00
//	24-31  Usage Data UL = 2048           0x00 .. 0x08 0x00
var secondaryRATGolden = []byte{
	0xC9, 0x00, 0x1B, 0x00,
	0x01, 0x00, 0x05,
	0xE8, 0x00, 0x00, 0x00,
	0xE8, 0x00, 0x00, 0x3C,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00,
}

// ntpOrigin is NTP second 0 — §8.132 NOTE: "the time in
// seconds relative to 00:00:00 on 1 January 1900".
var ntpOrigin = time.Date(1900, time.January, 1, 0, 0, 0, 0, time.UTC)

func TestSecondaryRATUsageDataReport_GoldenDecode(t *testing.T) {
	ies, err := ie.ParseIEs(secondaryRATGolden)
	if err != nil || len(ies) != 1 {
		t.Fatalf("ParseIEs = %v, %v", ies, err)
	}
	r, err := ies[0].SecondaryRATUsageDataReportValue()
	if err != nil {
		t.Fatalf("SecondaryRATUsageDataReportValue: %v", err)
	}
	start := ntpOrigin.Add(0xE8000000 * time.Second)
	want := ie.SecondaryRATUsageReport{IRPGW: true, RATType: ie.SecondaryRATTypeNR, EBI: 5, Start: start, End: start.Add(60 * time.Second), DL: 4096, UL: 2048}
	if r != want {
		t.Fatalf("decoded %+v\nwant    %+v", r, want)
	}
}

func TestSecondaryRATUsageDataReport_GoldenEncode(t *testing.T) {
	start := ntpOrigin.Add(0xE8000000 * time.Second)
	got := ie.NewSecondaryRATUsageDataReport(ie.SecondaryRATUsageReport{IRPGW: true, RATType: ie.SecondaryRATTypeNR, EBI: 5, Start: start, End: start.Add(60 * time.Second), DL: 4096, UL: 2048}).Marshal()
	if !bytes.Equal(got, secondaryRATGolden) {
		t.Fatalf("encoded % x\nwant    % x", got, secondaryRATGolden)
	}
}

// The NTP origin: second 2208988800 is the Unix epoch (70 years of 365
// days plus 17 leap days, × 86400).
func TestSecondaryRATUsageDataReport_NTPOrigin(t *testing.T) {
	v := append([]byte(nil), secondaryRATGolden[4:]...)
	copy(v[3:7], []byte{0x83, 0xAA, 0x7E, 0x80}) // 2208988800
	copy(v[7:11], []byte{0x83, 0xAA, 0x7E, 0x80})
	r, err := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: v}).SecondaryRATUsageDataReportValue()
	if err != nil {
		t.Fatal(err)
	}
	if !r.Start.Equal(time.Unix(0, 0)) {
		t.Fatalf("NTP 2208988800 decoded as %s, want the Unix epoch", r.Start)
	}
}

// C17: every state of octet 5's IRSGW (bit 2) and IRPGW (bit 1), with the
// spare bits 8-3 set — §7.7.8: "The receiver shall not check the content of
// an information element field that is defined as 'spare'."
func TestSecondaryRATUsageDataReport_FlagStates(t *testing.T) {
	for _, c := range []struct {
		octet5       byte
		irsgw, irpgw bool
	}{
		{0x00, false, false}, {0x01, false, true}, {0x02, true, false}, {0x03, true, true},
		{0xFC, false, false}, {0xFF, true, true},
	} {
		v := append([]byte(nil), secondaryRATGolden[4:]...)
		v[0] = c.octet5
		r, err := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: v}).SecondaryRATUsageDataReportValue()
		if err != nil {
			t.Fatalf("octet 5 %#02x: %v", c.octet5, err)
		}
		if r.IRSGW != c.irsgw || r.IRPGW != c.irpgw {
			t.Fatalf("octet 5 %#02x: IRSGW=%v IRPGW=%v, want %v %v", c.octet5, r.IRSGW, r.IRPGW, c.irsgw, c.irpgw)
		}
		enc := ie.NewSecondaryRATUsageDataReport(r).Value[0]
		if want := c.octet5 & 0x03; enc != want {
			t.Fatalf("re-encoded octet 5 = %#02x, want %#02x", enc, want)
		}
	}
	// Octet 7: the spare high nibble is ignored, the EBI is the low one.
	v := append([]byte(nil), secondaryRATGolden[4:]...)
	v[2] = 0xF6
	if r, _ := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: v}).SecondaryRATUsageDataReportValue(); r.EBI != 6 {
		t.Fatalf("EBI = %d, want 6", r.EBI)
	}
	// Table 8.132-1 "Unlicensed Spectrum | 1".
	v[1] = 1
	if r, _ := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: v}).SecondaryRATUsageDataReportValue(); r.RATType != ie.SecondaryRATTypeUnlicensed {
		t.Fatalf("RAT Type = %d, want 1", r.RATType)
	}
}

func TestSecondaryRATUsageDataReport_Lengths(t *testing.T) {
	v := secondaryRATGolden[4:]
	// §7.7.7: shorter than the fixed octets is an error.
	if _, err := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: v[:26]}).SecondaryRATUsageDataReportValue(); err == nil {
		t.Fatal("26-octet report accepted")
	}
	// "32 to (n+4) | These octet(s) is/are present only if explicitly
	// specified": extra octets are discarded.
	long := append(append([]byte(nil), v...), 0xAA, 0xBB)
	r, err := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: long}).SecondaryRATUsageDataReportValue()
	if err != nil || r.UL != 2048 {
		t.Fatalf("29-octet report = %+v, %v", r, err)
	}
	// End before Start is semantically incorrect.
	bad := append([]byte(nil), v...)
	bad[7] = 0xE7 // End = 0xE700003C, before Start = 0xE8000000
	if _, err := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: bad}).SecondaryRATUsageDataReportValue(); err == nil {
		t.Fatal("report ending before it starts accepted")
	}
	if _, err := (&ie.IE{Type: ie.TypeEBI, Value: v}).SecondaryRATUsageDataReportValue(); err == nil {
		t.Fatal("wrong IE type accepted")
	}
}

// C20: the report arrives from the SGW inside a Modify Bearer Request.
func FuzzSecondaryRATUsageDataReportValue(f *testing.F) {
	f.Add(secondaryRATGolden[4:])
	f.Add(secondaryRATGolden[4:30])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, v []byte) {
		r, err := (&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: v}).SecondaryRATUsageDataReportValue()
		if err != nil {
			return
		}
		if r.End.Before(r.Start) || r.EBI > 15 {
			t.Fatalf("accepted %+v", r)
		}
		// Round trip of the fixed part; spare bits are not kept.
		got := ie.NewSecondaryRATUsageDataReport(r).Value
		if got[0] != v[0]&0x03 || got[1] != v[1] || got[2] != v[2]&0x0F || !bytes.Equal(got[3:], v[3:27]) {
			t.Fatalf("round trip % x, want % x", got, v[:27])
		}
	})
}
