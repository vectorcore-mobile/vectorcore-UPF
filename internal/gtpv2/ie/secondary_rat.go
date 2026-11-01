package ie

import (
	"encoding/binary"
	"fmt"
	"time"
)

// Secondary RAT Usage Data Report (audit M-1) — TS 29.274 Rel-15 §8.132,
// Figure 8.132-1:
//
//	| 1 | Type = 201 (decimal) |
//	| 5 | Spare | IRSGW | IRPGW |
//	| 6  | Secondary RAT Type  |
//	| 7 | Spare (all bits set to 0) | EPS Bearer ID (EBI) |
//	| 8-11 | Start timestamp |
//	| 12-15 | End timestamp |
//	| 16-23 | Usage Data DL |
//	| 24-31 | Usage Data UL |
const (
	TypeSecondaryRATUsageDataReport uint8 = 201

	// §8.132: "Bit 1 – IRPGW (Intended Receiver PGW): ... If set to 1 the
	// SGW shall forward it to PGW and PGW shall store it."
	SecondaryRATIRPGW uint8 = 0x01
	// §8.132: "Bit 2 – IRSGW (Intended Receiver SGW)".
	SecondaryRATIRSGW uint8 = 0x02

	// Table 8.132-1: "NR | 0", "Unlicensed Spectrum | 1", "<spare> | 2-255".
	SecondaryRATTypeNR         uint8 = 0
	SecondaryRATTypeUnlicensed uint8 = 1
)

// secondaryRATReportLen is Figure 8.132-1's fixed part: octets 5 to 31 (the
// value starts at octet 5). "32 to (n+4) | These octet(s) is/are present
// only if explicitly specified" — extra octets are discarded (§7.7.7).
const secondaryRATReportLen = 31 - 5 + 1

// ntpEpoch is §8.132's timestamp origin: "The encoding is defined as the
// time in seconds relative to 00:00:00 on 1 January 1900."
var ntpEpoch = time.Date(1900, time.January, 1, 0, 0, 0, 0, time.UTC)

// SecondaryRATUsageReport is one decoded Secondary RAT Usage Data Report.
type SecondaryRATUsageReport struct {
	IRSGW, IRPGW bool
	RATType      uint8
	EBI          uint8
	Start, End   time.Time
	// DL and UL are octets. Figure 8.132-1 puts DL before UL.
	DL, UL uint64
}

// NewSecondaryRATUsageDataReport encodes r per Figure 8.132-1.
func NewSecondaryRATUsageDataReport(r SecondaryRATUsageReport) *IE {
	v := make([]byte, secondaryRATReportLen)
	if r.IRSGW {
		v[0] |= SecondaryRATIRSGW
	}
	if r.IRPGW {
		v[0] |= SecondaryRATIRPGW
	}
	v[1] = r.RATType
	v[2] = r.EBI & 0x0F
	binary.BigEndian.PutUint32(v[3:7], ntpSeconds(r.Start))
	binary.BigEndian.PutUint32(v[7:11], ntpSeconds(r.End))
	binary.BigEndian.PutUint64(v[11:19], r.DL)
	binary.BigEndian.PutUint64(v[19:27], r.UL)
	return &IE{Type: TypeSecondaryRATUsageDataReport, Value: v}
}

// SecondaryRATUsageDataReportValue decodes a Secondary RAT Usage Data
// Report. Spare bits are not checked (§7.7.8: "The receiver shall not
// check the content of an information element field that is defined as
// 'spare'"). An End timestamp before Start is semantically incorrect.
func (i *IE) SecondaryRATUsageDataReportValue() (SecondaryRATUsageReport, error) {
	if i.Type != TypeSecondaryRATUsageDataReport {
		return SecondaryRATUsageReport{}, fmt.Errorf("IE type %d is not Secondary RAT Usage Data Report", i.Type)
	}
	if len(i.Value) < secondaryRATReportLen {
		return SecondaryRATUsageReport{}, fmt.Errorf("Secondary RAT Usage Data Report too short: %d octets (need %d)", len(i.Value), secondaryRATReportLen)
	}
	v := i.Value
	r := SecondaryRATUsageReport{
		IRSGW:   v[0]&SecondaryRATIRSGW != 0,
		IRPGW:   v[0]&SecondaryRATIRPGW != 0,
		RATType: v[1],
		EBI:     v[2] & 0x0F,
		Start:   ntpTime(binary.BigEndian.Uint32(v[3:7])),
		End:     ntpTime(binary.BigEndian.Uint32(v[7:11])),
		DL:      binary.BigEndian.Uint64(v[11:19]),
		UL:      binary.BigEndian.Uint64(v[19:27]),
	}
	if r.End.Before(r.Start) {
		return SecondaryRATUsageReport{}, fmt.Errorf("Secondary RAT Usage Data Report ends (%s) before it starts (%s)", r.End, r.Start)
	}
	return r, nil
}

func ntpTime(s uint32) time.Time { return ntpEpoch.Add(time.Duration(s) * time.Second) }

func ntpSeconds(t time.Time) uint32 {
	if t.Before(ntpEpoch) {
		return 0
	}
	return uint32(t.Sub(ntpEpoch) / time.Second)
}
