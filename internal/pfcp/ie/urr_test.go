package ie_test

import (
	"bytes"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
)

// TestMeasurementMethodWireFormat is a golden-byte test derived from TS
// 29.244 Rel-15 §8.2.40 Figure 8.2.40-1 (Bit 2 = VOLUM = 0x02) — C6/C14.
func TestMeasurementMethodWireFormat(t *testing.T) {
	got := ie.NewMeasurementMethodVolume().Marshal()
	want := []byte{0x00, 0x3E, 0x00, 0x01, 0x02} // type=62, len=1, VOLUM bit
	if !bytes.Equal(got, want) {
		t.Fatalf("NewMeasurementMethodVolume().Marshal() = % x, want % x", got, want)
	}
	isVol, err := (&ie.IE{Type: ie.TypeMeasurementMethod, Value: got[4:]}).MeasurementMethodIsVolume()
	if err != nil || !isVol {
		t.Fatalf("MeasurementMethodIsVolume = %v err=%v, want true", isVol, err)
	}
	// C17: exercise a non-VOLUM state too (DURAT only) — this project
	// never produces it but must decode it as "not volume" without error.
	durOnly := &ie.IE{Type: ie.TypeMeasurementMethod, Value: []byte{0x01}}
	isVol, err = durOnly.MeasurementMethodIsVolume()
	if err != nil || isVol {
		t.Fatalf("MeasurementMethodIsVolume(DURAT-only) = %v err=%v, want false", isVol, err)
	}
}

// TestReportTypeWireFormat is a golden-byte test from TS 29.244 Rel-15
// §8.2.21 Figure 8.2.21-1 (Bit 2 = USAR = 0x02) — C6/C14.
func TestReportTypeWireFormat(t *testing.T) {
	got := ie.NewReportTypeUsageReport().Marshal()
	want := []byte{0x00, 0x27, 0x00, 0x01, 0x02} // type=39, len=1, USAR bit
	if !bytes.Equal(got, want) {
		t.Fatalf("NewReportTypeUsageReport().Marshal() = % x, want % x", got, want)
	}
	isUsar, err := (&ie.IE{Type: ie.TypeReportType, Value: got[4:]}).ReportTypeIsUsageReport()
	if err != nil || !isUsar {
		t.Fatalf("ReportTypeIsUsageReport = %v err=%v, want true", isUsar, err)
	}
	// C17: DLDR-only (bit 1) must decode as "not USAR" without error.
	dldrOnly := &ie.IE{Type: ie.TypeReportType, Value: []byte{0x01}}
	isUsar, err = dldrOnly.ReportTypeIsUsageReport()
	if err != nil || isUsar {
		t.Fatalf("ReportTypeIsUsageReport(DLDR-only) = %v err=%v, want false", isUsar, err)
	}
}

// TestUsageReportTriggerWireFormat is a golden-byte test from TS 29.244
// Rel-15 §8.2.41 Figure 8.2.41-1 (Octet 5 bit 2 = VOLTH = 0x02, Octet 6
// bit 1 = VOLQU = 0x01) — C6/C14/C17 (all three states this project
// actually produces: VOLTH-only, VOLQU-only, both).
func TestUsageReportTriggerWireFormat(t *testing.T) {
	cases := []struct {
		name string
		t    ie.UsageReportTrigger
		want []byte
	}{
		{"VOLTH only", ie.UsageReportTrigger{VolumeThreshold: true}, []byte{0x00, 0x3F, 0x00, 0x02, 0x02, 0x00}},
		{"VOLQU only", ie.UsageReportTrigger{VolumeQuota: true}, []byte{0x00, 0x3F, 0x00, 0x02, 0x00, 0x01}},
		{"both", ie.UsageReportTrigger{VolumeThreshold: true, VolumeQuota: true}, []byte{0x00, 0x3F, 0x00, 0x02, 0x02, 0x01}},
		// Figure 8.2.41-1 octet 6 bit 4 = TERMR -> 0x08.
		{"TERMR only", ie.UsageReportTrigger{Termination: true}, []byte{0x00, 0x3F, 0x00, 0x02, 0x00, 0x08}},
		{"all three", ie.UsageReportTrigger{VolumeThreshold: true, VolumeQuota: true, Termination: true}, []byte{0x00, 0x3F, 0x00, 0x02, 0x02, 0x09}},
		{"none", ie.UsageReportTrigger{}, []byte{0x00, 0x3F, 0x00, 0x02, 0x00, 0x00}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ie.NewUsageReportTrigger(c.t).Marshal()
			if !bytes.Equal(got, c.want) {
				t.Fatalf("NewUsageReportTrigger(%+v).Marshal() = % x, want % x", c.t, got, c.want)
			}
			decoded, err := (&ie.IE{Type: ie.TypeUsageReportTrigger, Value: got[4:]}).UsageReportTriggerValue()
			if err != nil || decoded != c.t {
				t.Fatalf("UsageReportTriggerValue = %+v err=%v, want %+v", decoded, err, c.t)
			}
		})
	}
}

// TestVolumeIEsWireFormat is a golden-byte test from TS 29.244 Rel-15
// §8.2.13/§8.2.44/§8.2.50 (shared TOVOL/ULVOL/DLVOL + Unsigned64 layout)
// — C6/C14, and C17 exercises TOVOL-only, ULVOL+DLVOL, and all-three.
func TestVolumeIEsWireFormat(t *testing.T) {
	cases := []struct {
		name string
		v    ie.Volume
		want []byte
	}{
		{"total only", ie.Volume{HasTotal: true, Total: 0x0102030405060708},
			[]byte{0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}},
		{"UL+DL", ie.Volume{HasUL: true, UL: 100, HasDL: true, DL: 200},
			[]byte{0x06, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 200}},
		{"all three", ie.Volume{HasTotal: true, Total: 300, HasUL: true, UL: 100, HasDL: true, DL: 200},
			[]byte{0x07, 0, 0, 0, 0, 0, 0, 1, 44, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 200}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ie.NewVolumeThreshold(c.v).Marshal()
			wantFull := append([]byte{0x00, 0x1F, 0x00, byte(len(c.want))}, c.want...)
			if !bytes.Equal(got, wantFull) {
				t.Fatalf("NewVolumeThreshold(%+v).Marshal() = % x, want % x", c.v, got, wantFull)
			}
			decoded, err := (&ie.IE{Type: ie.TypeVolumeThreshold, Value: got[4:]}).VolumeThresholdValue()
			if err != nil || decoded != c.v {
				t.Fatalf("VolumeThresholdValue = %+v err=%v, want %+v", decoded, err, c.v)
			}
			// Volume Quota and Volume Measurement share the same codec —
			// round-trip each through its own type too.
			gotQ := ie.NewVolumeQuota(c.v).Marshal()
			decodedQ, err := (&ie.IE{Type: ie.TypeVolumeQuota, Value: gotQ[4:]}).VolumeQuotaValue()
			if err != nil || decodedQ != c.v {
				t.Fatalf("VolumeQuotaValue round-trip = %+v err=%v, want %+v", decodedQ, err, c.v)
			}
			gotM := ie.NewVolumeMeasurement(c.v).Marshal()
			decodedM, err := (&ie.IE{Type: ie.TypeVolumeMeasurement, Value: gotM[4:]}).VolumeMeasurementValue()
			if err != nil || decodedM != c.v {
				t.Fatalf("VolumeMeasurementValue round-trip = %+v err=%v, want %+v", decodedM, err, c.v)
			}
		})
	}
}

func TestVolumeValue_RejectsTruncated(t *testing.T) {
	cases := [][]byte{
		nil,
		{0x01},             // TOVOL set but no 8-byte field follows
		{0x01, 1, 2, 3, 4}, // TOVOL set, field truncated to 4 bytes
	}
	for _, v := range cases {
		if _, err := (&ie.IE{Type: ie.TypeVolumeThreshold, Value: v}).VolumeThresholdValue(); err == nil {
			t.Fatalf("VolumeThresholdValue(% x) = nil error, want error", v)
		}
	}
}

func TestURRIDAndURSEQNWireFormat(t *testing.T) {
	got := ie.NewURRID(0xAABBCCDD).Marshal()
	want := []byte{0x00, 0x51, 0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD} // type=81
	if !bytes.Equal(got, want) {
		t.Fatalf("NewURRID().Marshal() = % x, want % x", got, want)
	}
	id, err := (&ie.IE{Type: ie.TypeURRID, Value: got[4:]}).URRIDValue()
	if err != nil || id != 0xAABBCCDD {
		t.Fatalf("URRIDValue = %d err=%v, want 0xAABBCCDD", id, err)
	}

	gotSeq := ie.NewURSEQN(7).Marshal()
	wantSeq := []byte{0x00, 0x68, 0x00, 0x04, 0, 0, 0, 7} // type=104
	if !bytes.Equal(gotSeq, wantSeq) {
		t.Fatalf("NewURSEQN(7).Marshal() = % x, want % x", gotSeq, wantSeq)
	}
	seq, err := (&ie.IE{Type: ie.TypeURSEQN, Value: gotSeq[4:]}).URSEQNValue()
	if err != nil || seq != 7 {
		t.Fatalf("URSEQNValue = %d err=%v, want 7", seq, err)
	}
}

// TestCreateURRAndUsageReportGrouping proves the grouped-IE round trip
// (Create URR per Table 7.5.2.4-1, Usage Report per Table 7.5.8.3-1) —
// this project's usual Create URR shape (URR ID + Measurement
// Method=VOLUM + Reporting Triggers=VOLTH|VOLQU + Volume Threshold +
// Volume Quota) and Usage Report shape (URR ID + UR-SEQN + Usage Report
// Trigger + Volume Measurement).
func TestCreateURRAndUsageReportGrouping(t *testing.T) {
	cur := ie.NewCreateURR(
		ie.NewURRID(1),
		ie.NewMeasurementMethodVolume(),
		ie.NewReportingTriggersVolume(),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: 90_000_000}),
		ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 100_000_000}),
	)
	children, err := parseChildren(t, cur)
	if err != nil {
		t.Fatalf("Create URR ChildIEs: %v", err)
	}
	if len(children) != 5 {
		t.Fatalf("Create URR children = %d, want 5", len(children))
	}

	ur := ie.NewUsageReport(
		ie.NewURRID(1),
		ie.NewURSEQN(0),
		ie.NewUsageReportTrigger(ie.UsageReportTrigger{VolumeThreshold: true}),
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: 90_000_000}),
	)
	urChildren, err := parseChildren(t, ur)
	if err != nil {
		t.Fatalf("Usage Report ChildIEs: %v", err)
	}
	if len(urChildren) != 4 {
		t.Fatalf("Usage Report children = %d, want 4", len(urChildren))
	}
}

// parseChildren decodes a grouped IE's raw value back into child IEs,
// using the same generic TLV parser every other grouped-IE test in this
// package relies on (ie.ParseIEs, exercised via message.Parse elsewhere;
// here we go straight at the grouped IE's own Value bytes).
func parseChildren(t *testing.T, grouped *ie.IE) ([]*ie.IE, error) {
	t.Helper()
	return ie.ParseIEs(grouped.Value)
}

// TestStartEndTimeWireFormat: golden bytes from TS 29.244 Rel-15
// §8.2.52/§8.2.53 (Type 75/76, 4-octet RFC 5905 seconds since 1900-01-01).
// 2000-01-01T00:00:00Z is 946684800 Unix seconds; + 2208988800 =
// 3155673600 = 0xBC17C200 NTP seconds.
func TestStartEndTimeWireFormat(t *testing.T) {
	at := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name   string
		ie     *ie.IE
		want   []byte
		decode func(*ie.IE) (time.Time, error)
	}{
		{"Start Time", ie.NewStartTime(at), []byte{0x00, 0x4B, 0x00, 0x04, 0xBC, 0x17, 0xC2, 0x00}, (*ie.IE).StartTimeValue},
		{"End Time", ie.NewEndTime(at), []byte{0x00, 0x4C, 0x00, 0x04, 0xBC, 0x17, 0xC2, 0x00}, (*ie.IE).EndTimeValue},
	} {
		if got := c.ie.Marshal(); !bytes.Equal(got, c.want) {
			t.Fatalf("%s Marshal = % x, want % x", c.name, got, c.want)
		}
		got, err := c.decode(c.ie)
		if err != nil || !got.Equal(at) {
			t.Fatalf("%s decode = %v err=%v, want %v", c.name, got, err, at)
		}
	}
	if _, err := (&ie.IE{Type: ie.TypeStartTime, Value: []byte{1, 2}}).StartTimeValue(); err == nil {
		t.Fatal("truncated Start Time accepted")
	}
}

// TestUsageReportDeletionType: Table 7.5.7.2-1 "Usage Report IE Type = 79".
func TestUsageReportDeletionType(t *testing.T) {
	got := ie.NewUsageReportDeletion(ie.NewURRID(1)).Marshal()
	if got[0] != 0x00 || got[1] != 79 {
		t.Fatalf("type octets = % x, want 00 4f", got[:2])
	}
}
