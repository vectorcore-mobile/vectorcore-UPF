// Package ie: URR (Usage Reporting Rule) IEs, Stage C Phase 10 — PFCP
// usage reporting so the SMF can bill/charge (Gy/RADIUS) based on real
// UPF-measured traffic, per TS 29.244 Rel-15. All type numbers and bit
// layouts below are extracted from docs/specs/29244-fa0.docx (Table
// 8.1.2-1 for type numbers, clause 8.2.x for each IE's figure) per C19 —
// see docs/compliance/phase10-pfcp-urr-usage-reporting.md for the full
// spec-review extract trail (Update URR's own quota-renewal usage is in
// docs/compliance/phase10b-gy-ocs-client.md).
//
// Scope cut (deliberate, documented, not silent — see the compliance
// doc): this project's Measurement Method is always VOLUM-only (Duration
// and Event measurement are not implemented — the UPF's dataplane
// measures bytes via its existing per-PDR BPF counters, see
// internal/upf/metrics.StatsReader, not elapsed time or discrete events).
// Reporting Triggers / Usage Report Trigger are scoped to VOLTH (Volume
// Threshold) and VOLQU (Volume Quota) — the two triggers a byte-counter
// poll can actually detect — plus the Usage-Report-Trigger-only TERMR
// (Termination Report) for the final report in a Session Deletion
// Response. PERIO, TIMTH/TIMQU, QUHTI, START/STOPT,
// DROTH, LIUSA, ENVCL, MACAR, EVETH/EVEQU are all encodable (full flag
// byte helpers below) but this project never sets or expects them this
// phase.
package ie

import (
	"encoding/binary"
	"fmt"
	"time"
)

// URR IE type codes per TS 29.244 Rel-15 Table 8.1.2-1, extracted from
// docs/specs/29244-fa0.docx:
const (
	TypeCreateURR           uint16 = 6   // "6 | Create URR | Extendable / Table 7.5.2.4-1"
	TypeUpdateURR           uint16 = 13  // "13 | Update URR | Extendable / Table 7.5.4.4"
	TypeRemoveURR           uint16 = 17  // "17 | Remove URR | Extendable / Table 7.5.4.8"
	TypeVolumeThreshold     uint16 = 31  // "31 | Volume Threshold | Extendable / Clause 8.2.13 | q+7-4"
	TypeTimeThreshold       uint16 = 32  // "32 | Time Threshold | Extendable / Clause 8.2.14 | 4"
	TypeReportingTriggers   uint16 = 37  // "37 | Reporting Triggers | Extendable / Clause 8.2.19 | 2"
	TypeReportType          uint16 = 39  // "39 | Report Type | Extendable / Clause 8.2.21 | 1"
	TypeMeasurementMethod   uint16 = 62  // "62 | Measurement Method | Extendable / Clause 8.2.40 | 1"
	TypeUsageReportTrigger  uint16 = 63  // "63 | Usage Report Trigger | Extendable / Clause 8.2.41 | 1"
	TypeVolumeMeasurement   uint16 = 66  // "66 | Volume Measurement | Extendable / Clause 8.2.44 | q+7-4"
	TypeDurationMeasurement uint16 = 67  // "67 | Duration Measurement | Extendable / Clause 8.2.45 | 4"
	TypeVolumeQuota         uint16 = 73  // "73 | Volume Quota | Extendable / Clause 8.2.50 | q+7-4"
	TypeTimeQuota           uint16 = 74  // "74 | Time Quota | Extendable / Clause 8.2.51 | 4"
	TypeURRID               uint16 = 81  // "81 | URR ID | Extendable / Clause 8.2.54 | 4"
	TypeURSEQN              uint16 = 104 // "104 | UR-SEQN | Fixed Length / Clause 8.2.71 | 4"
	// TypeUsageReport is the "Usage Report IE within PFCP Session Report
	// Request" (Table 7.5.8.3-1 header: "Usage Report IE Type = 80
	// (decimal)"; Table 8.1.2-1: "80 | Usage Report (Session Report
	// Request)"). Each message that carries a Usage Report has its own type
	// number — see TypeUsageReportDeletion.
	TypeUsageReport uint16 = 80
	// TypeUsageReportDeletion is the Usage Report IE within PFCP Session
	// Deletion Response — Table 7.5.7.2-1 header: "Usage Report IE Type =
	// 79 (decimal)"; Table 8.1.2-1: "79 | Usage Report (Session Deletion
	// Response) | Extendable / Table 7.5.7.2-1".
	TypeUsageReportDeletion uint16 = 79
	// TypeStartTime/TypeEndTime — Table 8.1.2-1: "75 | Start Time |
	// Extendable / Clause 8.2.52 | 4", "76 | End Time | Extendable /
	// Clause 8.2.53 | 4".
	TypeStartTime uint16 = 75
	TypeEndTime   uint16 = 76
)

// NewURRID builds a URR ID IE per TS 29.244 Rel-15 §8.2.54: same 4-byte
// unsigned integer shape as QER ID/PDR ID/FAR ID.
func NewURRID(id uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, id)
	return &IE{Type: TypeURRID, Value: val}
}

// URRIDValue decodes a URR ID IE.
func (i *IE) URRIDValue() (uint32, error) {
	if i.Type != TypeURRID {
		return 0, fmt.Errorf("IE type %d is not URR ID (%d)", i.Type, TypeURRID)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("URR ID IE too short")
	}
	return binary.BigEndian.Uint32(i.Value), nil
}

// Measurement Method flag bits, TS 29.244 Rel-15 §8.2.40 Figure 8.2.40-1,
// Octet 5: "Bit 1 – DURAT ... Bit 2 – VOLUM ... Bit 3 – EVENT ...". This
// project only ever sets measurementMethodVOLUM (see package doc comment).
const (
	measurementMethodDURAT uint8 = 0x01
	measurementMethodVOLUM uint8 = 0x02
	measurementMethodEVENT uint8 = 0x04
)

// NewMeasurementMethodVolume builds a Measurement Method IE with only
// VOLUM set — this project's only supported measurement method (package
// doc comment).
func NewMeasurementMethodVolume() *IE {
	return &IE{Type: TypeMeasurementMethod, Value: []byte{measurementMethodVOLUM}}
}

// MeasurementMethodIsVolume reports whether the VOLUM bit is set (the
// only case this project produces or expects).
func (i *IE) MeasurementMethodIsVolume() (bool, error) {
	if i.Type != TypeMeasurementMethod {
		return false, fmt.Errorf("IE type %d is not Measurement Method (%d)", i.Type, TypeMeasurementMethod)
	}
	if len(i.Value) < 1 {
		return false, fmt.Errorf("Measurement Method IE too short")
	}
	return i.Value[0]&measurementMethodVOLUM != 0, nil
}

// Reporting Triggers / Usage Report Trigger share the same Octet-5/6(/7)
// flag layout family (§8.2.19 Figure 8.2.19-1 for Reporting Triggers,
// §8.2.41 Figure 8.2.41-1 for Usage Report Trigger — the request-side
// "please tell me when" bits and the report-side "here's why I'm telling
// you" bits use the same bit positions for VOLTH/VOLQU). This project
// only sets/reads VOLTH (Octet 5 bit 2) and VOLQU (Octet 6 bit 1) — see
// package doc comment.
const (
	reportingTriggerVOLTH       uint8 = 0x02 // Octet 5, bit 2
	reportingTriggerVOLQUOctet6 uint8 = 0x01 // Octet 6, bit 1
	// usageReportTriggerTERMROctet6 — Figure 8.2.41-1 octet 6 "EVETH |
	// MACAR | ENVCL | MONIT | TERMR | LIUSA | TIMQU | VOLQU" (bits 8..1):
	// "Bit 4 – TERMR (Termination Report): when set to "1", this indicates
	// a usage report being reported (in a PFCP Session Deletion Response)
	// for a URR due to the termination of the PFCP session". Usage Report
	// Trigger only — TERMR is not a Reporting Triggers bit.
	usageReportTriggerTERMROctet6 uint8 = 0x08
)

// NewReportingTriggersVolume builds a Reporting Triggers IE requesting
// both Volume Threshold and Volume Quota reporting — this project's only
// supported trigger combination (package doc comment).
func NewReportingTriggersVolume() *IE {
	return &IE{Type: TypeReportingTriggers, Value: []byte{reportingTriggerVOLTH, reportingTriggerVOLQUOctet6}}
}

// UsageReportTrigger, decoded (this project's scoped subset: VolumeThreshold
// = Octet 5 bit 2 (VOLTH), VolumeQuota = Octet 6 bit 1 (VOLQU)). Per
// §8.2.41: "At least one bit shall be set to '1'."
type UsageReportTrigger struct {
	VolumeThreshold bool
	VolumeQuota     bool
	// Termination is TERMR (Octet 6 bit 4): the final report for a URR in
	// a PFCP Session Deletion Response.
	Termination bool
}

// NewUsageReportTrigger builds a Usage Report Trigger IE from t (Octet 7's
// EVEQU spare bit and Octets 5/6's other bits all zero — this project
// only ever reports VOLTH/VOLQU, package doc comment).
func NewUsageReportTrigger(t UsageReportTrigger) *IE {
	var o5, o6 uint8
	if t.VolumeThreshold {
		o5 |= reportingTriggerVOLTH
	}
	if t.VolumeQuota {
		o6 |= reportingTriggerVOLQUOctet6
	}
	if t.Termination {
		o6 |= usageReportTriggerTERMROctet6
	}
	return &IE{Type: TypeUsageReportTrigger, Value: []byte{o5, o6}}
}

// UsageReportTriggerValue decodes a Usage Report Trigger IE's VOLTH/VOLQU
// bits (this project's scoped subset — other bits, if a real peer ever
// sets them, are silently ignored, not rejected, matching C1's "C-IEs must
// not be rejected if their content includes bits this project doesn't
// act on").
func (i *IE) UsageReportTriggerValue() (UsageReportTrigger, error) {
	if i.Type != TypeUsageReportTrigger {
		return UsageReportTrigger{}, fmt.Errorf("IE type %d is not Usage Report Trigger (%d)", i.Type, TypeUsageReportTrigger)
	}
	if len(i.Value) < 2 {
		return UsageReportTrigger{}, fmt.Errorf("Usage Report Trigger IE too short")
	}
	return UsageReportTrigger{
		VolumeThreshold: i.Value[0]&reportingTriggerVOLTH != 0,
		VolumeQuota:     i.Value[1]&reportingTriggerVOLQUOctet6 != 0,
		Termination:     i.Value[1]&usageReportTriggerTERMROctet6 != 0,
	}, nil
}

// Volume Threshold / Volume Quota / Volume Measurement all share the same
// Octet-5 TOVOL/ULVOL/DLVOL flag + conditional Unsigned64 field layout —
// §8.2.13 Figure 8.2.13-1 (Threshold), §8.2.50 Figure 8.2.50-1 (Quota),
// §8.2.44 Figure 8.2.44-1 (Measurement): "Bit 1 – TOVOL ... Bit 2 – ULVOL
// ... Bit 3 – DLVOL ... The Total Volume, Uplink Volume and Downlink
// Volume fields shall be encoded as an Unsigned64 binary integer value."
const (
	volumeFlagTOVOL uint8 = 0x01
	volumeFlagULVOL uint8 = 0x02
	volumeFlagDLVOL uint8 = 0x04
)

// Volume is the decoded shape shared by Volume Threshold, Volume Quota,
// and Volume Measurement (bytes, per the octet count these fields'
// figures specify — TS 29.244 does not distinguish packet vs. byte
// counting in these IEs; this project always uses byte counts, from
// internal/upf/metrics.StatsReader).
type Volume struct {
	HasTotal bool
	Total    uint64
	HasUL    bool
	UL       uint64
	HasDL    bool
	DL       uint64
}

func marshalVolume(t uint16, v Volume) *IE {
	var flags uint8
	var body []byte
	if v.HasTotal {
		flags |= volumeFlagTOVOL
		body = binary.BigEndian.AppendUint64(body, v.Total)
	}
	if v.HasUL {
		flags |= volumeFlagULVOL
		body = binary.BigEndian.AppendUint64(body, v.UL)
	}
	if v.HasDL {
		flags |= volumeFlagDLVOL
		body = binary.BigEndian.AppendUint64(body, v.DL)
	}
	val := append([]byte{flags}, body...)
	return &IE{Type: t, Value: val}
}

func volumeValue(i *IE, wantType uint16, name string) (Volume, error) {
	if i.Type != wantType {
		return Volume{}, fmt.Errorf("IE type %d is not %s (%d)", i.Type, name, wantType)
	}
	if len(i.Value) < 1 {
		return Volume{}, fmt.Errorf("%s IE too short", name)
	}
	flags := i.Value[0]
	off := 1
	var v Volume
	next := func() (uint64, error) {
		if off+8 > len(i.Value) {
			return 0, fmt.Errorf("%s IE too short", name)
		}
		val := binary.BigEndian.Uint64(i.Value[off : off+8])
		off += 8
		return val, nil
	}
	var err error
	if flags&volumeFlagTOVOL != 0 {
		v.HasTotal = true
		if v.Total, err = next(); err != nil {
			return Volume{}, err
		}
	}
	if flags&volumeFlagULVOL != 0 {
		v.HasUL = true
		if v.UL, err = next(); err != nil {
			return Volume{}, err
		}
	}
	if flags&volumeFlagDLVOL != 0 {
		v.HasDL = true
		if v.DL, err = next(); err != nil {
			return Volume{}, err
		}
	}
	return v, nil
}

// NewVolumeThreshold builds a Volume Threshold IE (§8.2.13).
func NewVolumeThreshold(v Volume) *IE { return marshalVolume(TypeVolumeThreshold, v) }

// VolumeThresholdValue decodes a Volume Threshold IE.
func (i *IE) VolumeThresholdValue() (Volume, error) {
	return volumeValue(i, TypeVolumeThreshold, "Volume Threshold")
}

// NewVolumeQuota builds a Volume Quota IE (§8.2.50).
func NewVolumeQuota(v Volume) *IE { return marshalVolume(TypeVolumeQuota, v) }

// VolumeQuotaValue decodes a Volume Quota IE.
func (i *IE) VolumeQuotaValue() (Volume, error) {
	return volumeValue(i, TypeVolumeQuota, "Volume Quota")
}

// NewVolumeMeasurement builds a Volume Measurement IE (§8.2.44).
func NewVolumeMeasurement(v Volume) *IE { return marshalVolume(TypeVolumeMeasurement, v) }

// VolumeMeasurementValue decodes a Volume Measurement IE.
func (i *IE) VolumeMeasurementValue() (Volume, error) {
	return volumeValue(i, TypeVolumeMeasurement, "Volume Measurement")
}

// Report Type flag bits, §8.2.21 Figure 8.2.21-1, Octet 5: "Bit 1 – DLDR
// ... Bit 2 – USAR ... Bit 3 – ERIR ... Bit 4 – UPIR ...". This project
// only ever sends USAR (Usage Report) — Downlink Data Report, Error
// Indication Report, and User Plane Inactivity Report are not
// implemented (no buffering/DDN, no error-indication relay, no
// inactivity timer this phase).
const reportTypeUSAR uint8 = 0x02

// NewReportTypeUsageReport builds a Report Type IE with only USAR set.
func NewReportTypeUsageReport() *IE {
	return &IE{Type: TypeReportType, Value: []byte{reportTypeUSAR}}
}

// ReportTypeIsUsageReport reports whether the USAR bit is set.
func (i *IE) ReportTypeIsUsageReport() (bool, error) {
	if i.Type != TypeReportType {
		return false, fmt.Errorf("IE type %d is not Report Type (%d)", i.Type, TypeReportType)
	}
	if len(i.Value) < 1 {
		return false, fmt.Errorf("Report Type IE too short")
	}
	return i.Value[0]&reportTypeUSAR != 0, nil
}

// NewURSEQN builds a UR-SEQN IE per TS 29.244 Rel-15 §8.2.71: 4-byte
// unsigned integer, unique per URR (this project uses a simple
// per-session monotonic counter — see internal/upf/pfcpserver's URR usage
// report sender).
func NewURSEQN(seqn uint32) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, seqn)
	return &IE{Type: TypeURSEQN, Value: val}
}

// URSEQNValue decodes a UR-SEQN IE.
func (i *IE) URSEQNValue() (uint32, error) {
	if i.Type != TypeURSEQN {
		return 0, fmt.Errorf("IE type %d is not UR-SEQN (%d)", i.Type, TypeURSEQN)
	}
	if len(i.Value) < 4 {
		return 0, fmt.Errorf("UR-SEQN IE too short")
	}
	return binary.BigEndian.Uint32(i.Value), nil
}

// NewCreateURR builds a Create URR grouped IE per TS 29.244 Rel-15 Table
// 7.5.2.4-1, type=6. M: URR ID, Measurement Method, Reporting Triggers
// (all quoted per C18 in the package's compliance doc). C: Volume
// Threshold ("shall be present if volume-based measurement is used and
// reporting is required upon reaching a volume threshold"), Volume Quota
// ("shall be present if volume-based measurement is used and the CP
// function needs to provision a Volume Quota") — this project always
// sends Measurement Method=VOLUM and both Volume Threshold and Volume
// Quota together (package doc comment's scope cut).
func NewCreateURR(children ...*IE) *IE { return newGrouped(TypeCreateURR, children...) }

// NewUpdateURR builds an Update URR grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.4, type=13. M: URR ID. C: Volume Threshold/Volume Quota ("shall be
// present if ... needs to be modified") — this project sends Volume Quota
// alone to re-provision quota after a Gy CCA-U grants a new one (the
// common case), never re-sending Measurement Method/Reporting Triggers
// once set at Create URR time.
func NewUpdateURR(children ...*IE) *IE { return newGrouped(TypeUpdateURR, children...) }

// NewRemoveURR builds a Remove URR grouped IE per TS 29.244 Rel-15 Table
// 7.5.4.8, type=17. M: URR ID.
func NewRemoveURR(children ...*IE) *IE { return newGrouped(TypeRemoveURR, children...) }

// NewUsageReport builds a Usage Report IE (within PFCP Session Report
// Request) per TS 29.244 Rel-15 Table 7.5.8.3-1, type=80. M: URR ID,
// UR-SEQN, Usage Report Trigger. C: Volume Measurement ("shall be present
// if a volume measurement needs to be reported") — this project always
// includes it (byte counting is its only measurement method).
func NewUsageReport(children ...*IE) *IE { return newGrouped(TypeUsageReport, children...) }

// NewUsageReportDeletion builds a Usage Report IE within PFCP Session
// Deletion Response per TS 29.244 Rel-15 Table 7.5.7.2-1, type=79. Same
// M/C children as NewUsageReport (URR ID, UR-SEQN, Usage Report Trigger M;
// Start/End Time and Volume Measurement C).
func NewUsageReportDeletion(children ...*IE) *IE {
	return newGrouped(TypeUsageReportDeletion, children...)
}

// ntpUnixOffset is the seconds between the NTP epoch (1900-01-01) and the
// Unix epoch (1970-01-01) — §8.2.52/§8.2.53 NOTE: "The encoding is
// defined as the time in seconds relative to 00:00:00 on 1 January 1900."
const ntpUnixOffset = 2208988800

func newNTPTime(t uint16, at time.Time) *IE {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, uint32(at.Unix()+ntpUnixOffset))
	return &IE{Type: t, Value: val}
}

func ntpTimeValue(i *IE, wantType uint16, name string) (time.Time, error) {
	if i.Type != wantType {
		return time.Time{}, fmt.Errorf("IE type %d is not %s (%d)", i.Type, name, wantType)
	}
	if len(i.Value) < 4 {
		return time.Time{}, fmt.Errorf("%s IE too short: %d bytes", name, len(i.Value))
	}
	return time.Unix(int64(binary.BigEndian.Uint32(i.Value[0:4]))-ntpUnixOffset, 0).UTC(), nil
}

// NewStartTime builds a Start Time IE per TS 29.244 Rel-15 §8.2.52 Figure
// 8.2.52-1: octets 5-8 "shall be encoded in the same format as the first
// four octets of the 64-bit timestamp format as defined in clause 6 of
// IETF RFC 5905". Table 7.5.7.2-1/7.5.8.3-1: C, "This IE shall be
// present, except if the Usage Report Trigger indicates 'Start of
// Traffic', 'Stop of Traffic' or 'MAC Addresses Reporting'" — i.e. always,
// for the volume/termination triggers this project reports.
func NewStartTime(at time.Time) *IE { return newNTPTime(TypeStartTime, at) }

// StartTimeValue decodes a Start Time IE.
func (i *IE) StartTimeValue() (time.Time, error) { return ntpTimeValue(i, TypeStartTime, "Start Time") }

// NewEndTime builds an End Time IE per TS 29.244 Rel-15 §8.2.53 Figure
// 8.2.53-1 (same encoding and presence condition as NewStartTime).
func NewEndTime(at time.Time) *IE { return newNTPTime(TypeEndTime, at) }

// EndTimeValue decodes an End Time IE.
func (i *IE) EndTimeValue() (time.Time, error) { return ntpTimeValue(i, TypeEndTime, "End Time") }
