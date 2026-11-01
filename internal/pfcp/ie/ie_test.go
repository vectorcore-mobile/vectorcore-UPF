package ie_test

import (
	"bytes"
	"net/netip"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
)

// TestIEWireFormat_GeneralTLV verifies the generic Type|Length|Value
// layout per TS 29.244 Rel-15 §8.1.1 Figure 8.1.1-2, derived directly
// from the figure, not from Marshal's own output.
func TestIEWireFormat_GeneralTLV(t *testing.T) {
	i := &ie.IE{Type: 19, Value: []byte{0x01}}
	got := i.Marshal()
	// Type=19 (0x0013), Length=1 (0x0001), Value=[0x01]
	want := []byte{0x00, 0x13, 0x00, 0x01, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal() = % x, want % x", got, want)
	}
}

// TestCauseWireFormat derives the golden vector from TS 29.244 Rel-15
// §8.2.1 Figure 8.2.1-1: Type=19, Length=1, Value=Cause value.
func TestCauseWireFormat(t *testing.T) {
	got := ie.NewCause(ie.CauseRequestAccepted).Marshal()
	want := []byte{0x00, 0x13, 0x00, 0x01, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewCause(1).Marshal() = % x, want % x", got, want)
	}
	// Exhaustive flag-state pass (C17 applied to PFCP): also exercise a
	// rejection-range cause value, not just the accepted-path value.
	got2 := ie.NewCause(ie.CauseSessionContextNotFound).Marshal()
	want2 := []byte{0x00, 0x13, 0x00, 0x01, 0x41} // 65 decimal = 0x41
	if !bytes.Equal(got2, want2) {
		t.Fatalf("NewCause(65).Marshal() = % x, want % x", got2, want2)
	}
}

// TestNodeIDIPv4WireFormat derives the golden vector from TS 29.244
// Rel-15 §8.2.38 Figure 8.2.38-1 / Table 8.2.38-2: Type=60, Value =
// NodeIDType nibble (0=IPv4) + 4-octet address.
func TestNodeIDIPv4WireFormat(t *testing.T) {
	addr := netip.MustParseAddr("10.0.0.1")
	got := ie.NewNodeIDIPv4(addr).Marshal()
	want := []byte{0x00, 0x3C, 0x00, 0x05, 0x00, 10, 0, 0, 1} // Type=60=0x3C, Length=5
	if !bytes.Equal(got, want) {
		t.Fatalf("NewNodeIDIPv4.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeNodeID, Value: got[4:]}).NodeIDIPv4Value()
	if err != nil {
		t.Fatalf("NodeIDIPv4Value: %v", err)
	}
	if decoded != addr {
		t.Fatalf("NodeIDIPv4Value = %v, want %v", decoded, addr)
	}
}

// TestFTEIDWireFormat_AllFlagStates exercises every F-TEID flag
// combination this phase uses, per TS 29.244 Rel-15 §8.2.3 Figure
// 8.2.3-1's octet-5 bit layout (V4=bit1=0x01, V6=bit2=0x02, CH=bit3=0x04,
// CHID=bit4=0x08) — C17: not just the CHOOSE path this phase's client
// exercises by default.
func TestFTEIDWireFormat_AllFlagStates(t *testing.T) {
	t.Run("CHOOSE_V4", func(t *testing.T) {
		got := ie.NewFTEIDChoose().Marshal()
		want := []byte{0x00, 0x15, 0x00, 0x01, 0x05} // Type=21=0x15, flags=CH|V4=0x04|0x01=0x05
		if !bytes.Equal(got, want) {
			t.Fatalf("NewFTEIDChoose.Marshal() = % x, want % x", got, want)
		}
		_, isChoose, err := (&ie.IE{Type: ie.TypeFTEID, Value: got[4:]}).FTEIDPFCPValue()
		if err != nil || !isChoose {
			t.Fatalf("FTEIDPFCPValue: isChoose=%v err=%v, want true, nil", isChoose, err)
		}
	})
	t.Run("static_V4_with_TEID_and_IP", func(t *testing.T) {
		addr := netip.MustParseAddr("192.0.2.1")
		got := ie.NewFTEIDv4(0xDEADBEEF, addr).Marshal()
		want := []byte{0x00, 0x15, 0x00, 0x09, 0x01, 0xDE, 0xAD, 0xBE, 0xEF, 192, 0, 2, 1}
		if !bytes.Equal(got, want) {
			t.Fatalf("NewFTEIDv4.Marshal() = % x, want % x", got, want)
		}
		f, isChoose, err := (&ie.IE{Type: ie.TypeFTEID, Value: got[4:]}).FTEIDPFCPValue()
		if err != nil || isChoose {
			t.Fatalf("FTEIDPFCPValue: isChoose=%v err=%v, want false, nil", isChoose, err)
		}
		if f.TEID != 0xDEADBEEF || f.IPv4 != addr {
			t.Fatalf("FTEIDPFCPValue = %+v, want TEID=0xDEADBEEF IPv4=%v", f, addr)
		}
	})
	t.Run("CH_without_V4_or_V6_is_rejected", func(t *testing.T) {
		// §8.2.3: "At least one of the V4 and V6 flags shall be set to '1'
		// ... when the UP function is requested to allocate the F-TEID."
		bad := &ie.IE{Type: ie.TypeFTEID, Value: []byte{ie.FTEIDFlagCH}}
		if _, _, err := bad.FTEIDPFCPValue(); err == nil {
			t.Fatal("FTEIDPFCPValue accepted CH=1 with no V4/V6 set; want error")
		}
	})
}

// TestFSEIDWireFormat derives the golden vector from TS 29.244 Rel-15
// §8.2.37 Figure 8.2.37-1: flags octet (V6=bit1=0x01, V4=bit2=0x02) |
// SEID(8) | IPv4(4).
func TestFSEIDWireFormat(t *testing.T) {
	addr := netip.MustParseAddr("172.16.0.9")
	got := ie.NewFSEID(0x0102030405060708, addr).Marshal()
	want := []byte{
		0x00, 0x39, 0x00, 0x0D, // Type=57=0x39, Length=13
		0x02,                                           // flags: V4=0x02
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // SEID
		172, 16, 0, 9, // IPv4
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewFSEID.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeFSEID, Value: got[4:]}).FSEIDValue()
	if err != nil || decoded.SEID != 0x0102030405060708 || decoded.IPv4 != addr {
		t.Fatalf("FSEIDValue = %+v err=%v", decoded, err)
	}
}

// TestUEIPAddressWireFormat derives the golden vector from TS 29.244
// Rel-15 §8.2.62 Figure 8.2.62-1: flags(V4=bit2=0x02, S/D=bit3=0x04) |
// IPv4(4). NewUEIPAddressDest always sets S/D=1 (destination), the
// downlink-PDI use case.
func TestUEIPAddressWireFormat(t *testing.T) {
	addr := netip.MustParseAddr("10.45.0.7")
	got := ie.NewUEIPAddressDest(addr).Marshal()
	want := []byte{0x00, 0x5D, 0x00, 0x05, 0x06, 10, 45, 0, 7} // Type=93=0x5D, flags=V4|SD=0x02|0x04=0x06
	if !bytes.Equal(got, want) {
		t.Fatalf("NewUEIPAddressDest.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeUEIPAddress, Value: got[4:]}).UEIPAddressValue()
	if err != nil || decoded.IPv4 != addr {
		t.Fatalf("UEIPAddressValue = %+v err=%v, want IPv4=%v", decoded, err, addr)
	}
}

// TestUEIPAddressWireFormat_IPv6 derives the golden vector from TS 29.244
// Rel-15 §8.2.62 Figure 8.2.62-1: flags(V6=bit1=0x01, S/D=bit3=0x04) |
// IPv6(16). IPv6D (bit4) left 0 per the spec's own default-/64 note.
func TestUEIPAddressWireFormat_IPv6(t *testing.T) {
	addr := netip.MustParseAddr("2001:db8:45::1")
	got := ie.NewUEIPAddressDestV6(addr).Marshal()
	addr16 := addr.As16()
	want := append([]byte{0x00, 0x5D, 0x00, 17, 0x05}, addr16[:]...) // flags=V6|SD=0x01|0x04=0x05
	if !bytes.Equal(got, want) {
		t.Fatalf("NewUEIPAddressDestV6.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeUEIPAddress, Value: got[4:]}).UEIPAddressValue()
	if err != nil || decoded.IPv6 != addr || decoded.IPv4.IsValid() {
		t.Fatalf("UEIPAddressValue = %+v err=%v, want IPv6=%v IPv4=invalid", decoded, err, addr)
	}
}

// TestUEIPAddressWireFormat_IPv4v6 proves the dual-stack field order:
// IPv4 field before IPv6 field (per Figure 8.2.62-1's "m to (m+3)" then
// "p to (p+15)" ordering) — the reverse of GTPv2-C's PAA IE.
func TestUEIPAddressWireFormat_IPv4v6(t *testing.T) {
	v4 := netip.MustParseAddr("10.45.0.7")
	v6 := netip.MustParseAddr("2001:db8:45::1")
	got := ie.NewUEIPAddressDestV4V6(v4, v6).Marshal()
	want := []byte{0x00, 0x5D, 0x00, 21, 0x07} // flags=V4|V6|SD=0x02|0x01|0x04=0x07
	v4b, v6b := v4.As4(), v6.As16()
	want = append(want, v4b[:]...)
	want = append(want, v6b[:]...)
	if !bytes.Equal(got, want) {
		t.Fatalf("NewUEIPAddressDestV4V6.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeUEIPAddress, Value: got[4:]}).UEIPAddressValue()
	if err != nil || decoded.IPv4 != v4 || decoded.IPv6 != v6 {
		t.Fatalf("UEIPAddressValue = %+v err=%v, want IPv4=%v IPv6=%v", decoded, err, v4, v6)
	}
}

// TestApplyActionWireFormat_AllFlagStates exercises both DROP and FORW —
// "One and only one of the DROP, FORW and BUFF flags shall be set to '1'"
// per TS 29.244 Rel-15 §8.2.26 — the two states this phase actually uses.
func TestApplyActionWireFormat_AllFlagStates(t *testing.T) {
	cases := []struct {
		name  string
		flags uint8
		want  byte
	}{
		{"DROP", ie.ApplyActionDROP, 0x01},
		{"FORW", ie.ApplyActionFORW, 0x02},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ie.NewApplyAction(c.flags).Marshal()
			want := []byte{0x00, 0x2C, 0x00, 0x01, c.want} // Type=44=0x2C
			if !bytes.Equal(got, want) {
				t.Fatalf("NewApplyAction(%s).Marshal() = % x, want % x", c.name, got, want)
			}
		})
	}
}

// TestSourceDestinationInterfaceWireFormat_AllValues exercises both
// Access(0) and Core(1) — TS 29.244 Rel-15 §8.2.2 Table 8.2.2-1 / §8.2.24
// Table 8.2.24-1 — the two interface values this phase's PDR/FAR model
// uses (SGi-LAN=2, CP-Function=3 are not used this phase).
func TestSourceDestinationInterfaceWireFormat_AllValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  uint8
	}{{"Access", ie.InterfaceAccess}, {"Core", ie.InterfaceCore}} {
		t.Run("Source_"+tc.name, func(t *testing.T) {
			got := ie.NewSourceInterface(tc.val).Marshal()
			want := []byte{0x00, 0x14, 0x00, 0x01, tc.val} // Type=20=0x14
			if !bytes.Equal(got, want) {
				t.Fatalf("NewSourceInterface(%s).Marshal() = % x, want % x", tc.name, got, want)
			}
		})
		t.Run("Destination_"+tc.name, func(t *testing.T) {
			got := ie.NewDestinationInterface(tc.val).Marshal()
			want := []byte{0x00, 0x2A, 0x00, 0x01, tc.val} // Type=42=0x2A
			if !bytes.Equal(got, want) {
				t.Fatalf("NewDestinationInterface(%s).Marshal() = % x, want % x", tc.name, got, want)
			}
		})
	}
}

// TestOuterHeaderCreationWireFormat derives the golden vector from TS
// 29.244 Rel-15 §8.2.56 Figure 8.2.56-1 / Table 8.2.56-1: Description(2,
// bit 5/1=GTP-U/UDP/IPv4=0x0100) | TEID(4) | IPv4(4).
func TestOuterHeaderCreationWireFormat(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.5")
	got := ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, 0x11223344, addr).Marshal()
	want := []byte{
		0x00, 0x54, 0x00, 0x0A, // Type=84=0x54, Length=10
		0x01, 0x00, // Description = 0x0100 (GTP-U/UDP/IPv4, octet5 bit1)
		0x11, 0x22, 0x33, 0x44, // TEID
		203, 0, 113, 5, // IPv4
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewOuterHeaderCreation.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeOuterHeaderCreation, Value: got[4:]}).OuterHeaderCreationValue()
	if err != nil || decoded.TEID != 0x11223344 || decoded.IPv4 != addr {
		t.Fatalf("OuterHeaderCreationValue = %+v err=%v", decoded, err)
	}
}

// TestOuterHeaderRemovalWireFormat derives the golden vector from TS
// 29.244 Rel-15 §8.2.64 Table 8.2.64-1: value=0 for GTP-U/UDP/IPv4.
func TestOuterHeaderRemovalWireFormat(t *testing.T) {
	got := ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4).Marshal()
	want := []byte{0x00, 0x5F, 0x00, 0x01, 0x00} // Type=95=0x5F
	if !bytes.Equal(got, want) {
		t.Fatalf("NewOuterHeaderRemoval.Marshal() = % x, want % x", got, want)
	}
}

// TestNetworkInstanceWireFormat verifies the Network Instance IE per TS
// 29.244 Rel-15 §8.2.4 Figure 8.2.4-1 (Type=22, an OctetString value with
// no fixed structure beyond the generic TLV) against bytes derived from
// the figure, and its round trip.
func TestNetworkInstanceWireFormat(t *testing.T) {
	got := ie.NewNetworkInstance("internet").Marshal()
	want := []byte{0x00, 0x16, 0x00, 0x08, 'i', 'n', 't', 'e', 'r', 'n', 'e', 't'} // Type=22=0x16, Length=8
	if !bytes.Equal(got, want) {
		t.Fatalf("NewNetworkInstance(\"internet\").Marshal() = % x, want % x", got, want)
	}

	parsed, err := ie.ParseIEs(got)
	if err != nil {
		t.Fatalf("ParseIEs: %v", err)
	}
	if len(parsed) != 1 {
		t.Fatalf("ParseIEs: got %d IEs, want 1", len(parsed))
	}
	ni, err := parsed[0].NetworkInstanceValue()
	if err != nil {
		t.Fatalf("NetworkInstanceValue: %v", err)
	}
	if ni != "internet" {
		t.Errorf("NetworkInstanceValue() = %q, want %q", ni, "internet")
	}
}

// TestNetworkInstanceEmptyValue verifies the zero-length case (spec-legal
// — Network Instance's "Variable Length" per Table 8.1.2-1 does not
// exclude an empty OctetString): must round-trip without error, not be
// confused with "IE absent".
func TestNetworkInstanceEmptyValue(t *testing.T) {
	got := ie.NewNetworkInstance("").Marshal()
	want := []byte{0x00, 0x16, 0x00, 0x00}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewNetworkInstance(\"\").Marshal() = % x, want % x", got, want)
	}
	parsed, err := ie.ParseIEs(got)
	if err != nil {
		t.Fatalf("ParseIEs: %v", err)
	}
	ni, err := parsed[0].NetworkInstanceValue()
	if err != nil {
		t.Fatalf("NetworkInstanceValue: %v", err)
	}
	if ni != "" {
		t.Errorf("NetworkInstanceValue() = %q, want empty", ni)
	}
}

// TestPDRIDFARIDPrecedenceWireFormat spot-checks the remaining scalar IE
// encodings against their spec-defined widths: PDR ID is 2 octets
// (§8.2.36), FAR ID and Precedence are 4 octets (§8.2.74, §8.2.11).
func TestPDRIDFARIDPrecedenceWireFormat(t *testing.T) {
	if got, want := ie.NewPDRID(0x0102).Marshal(), []byte{0x00, 0x38, 0x00, 0x02, 0x01, 0x02}; !bytes.Equal(got, want) {
		t.Fatalf("NewPDRID.Marshal() = % x, want % x", got, want)
	}
	if got, want := ie.NewFARID(0x01020304).Marshal(), []byte{0x00, 0x6C, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}; !bytes.Equal(got, want) {
		t.Fatalf("NewFARID.Marshal() = % x, want % x", got, want)
	}
	if got, want := ie.NewPrecedence(100).Marshal(), []byte{0x00, 0x1D, 0x00, 0x04, 0x00, 0x00, 0x00, 0x64}; !bytes.Equal(got, want) {
		t.Fatalf("NewPrecedence(100).Marshal() = % x, want % x", got, want)
	}
}

// TestQERIDWireFormat derives the golden vector from TS 29.244 Rel-15
// §8.2.75 Figure 8.2.75-1: Type=109 (0x6D), 4-byte unsigned.
func TestQERIDWireFormat(t *testing.T) {
	got := ie.NewQERID(1).Marshal()
	want := []byte{0x00, 0x6D, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewQERID(1).Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeQERID, Value: got[4:]}).QERIDValue()
	if err != nil || decoded != 1 {
		t.Fatalf("QERIDValue = %d err=%v, want 1", decoded, err)
	}
}

// TestQERCorrelationIDWireFormat derives the golden vector from TS 29.244
// Rel-15 §8.2.10 Figure 8.2.10-1: Type=28 (0x1C), 4-byte unsigned.
func TestQERCorrelationIDWireFormat(t *testing.T) {
	got := ie.NewQERCorrelationID(0x12345678).Marshal()
	want := []byte{0x00, 0x1C, 0x00, 0x04, 0x12, 0x34, 0x56, 0x78}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewQERCorrelationID.Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeQERCorrelationID, Value: got[4:]}).QERCorrelationIDValue()
	if err != nil || decoded != 0x12345678 {
		t.Fatalf("QERCorrelationIDValue = %#x err=%v, want 0x12345678", decoded, err)
	}
}

// TestGateStatusWireFormat_AllStates derives the golden vectors from TS
// 29.244 Rel-15 §8.2.7 Figure 8.2.7-1 (Type=25=0x19, octet 5: bits 8-5
// spare, bits 4-3 = UL Gate, bits 2-1 = DL Gate) and Tables 8.2.7-1/
// 8.2.7-2 (OPEN=0, CLOSED=1). C17: exercises every UL/DL combination, not
// just the always-open state this phase's provisioner currently sends.
func TestGateStatusWireFormat_AllStates(t *testing.T) {
	cases := []struct {
		g    ie.GateStatus
		byte byte
	}{
		{ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}, 0x00},
		{ie.GateStatus{UL: ie.GateClosed, DL: ie.GateOpen}, 0x04},
		{ie.GateStatus{UL: ie.GateOpen, DL: ie.GateClosed}, 0x01},
		{ie.GateStatus{UL: ie.GateClosed, DL: ie.GateClosed}, 0x05},
	}
	for _, c := range cases {
		got := ie.NewGateStatus(c.g).Marshal()
		want := []byte{0x00, 0x19, 0x00, 0x01, c.byte}
		if !bytes.Equal(got, want) {
			t.Fatalf("NewGateStatus(%+v).Marshal() = % x, want % x", c.g, got, want)
		}
		decoded, err := (&ie.IE{Type: ie.TypeGateStatus, Value: got[4:]}).GateStatusValue()
		if err != nil || decoded != c.g {
			t.Fatalf("GateStatusValue = %+v err=%v, want %+v", decoded, err, c.g)
		}
	}
}

// TestMBRGBRWireFormat derives the golden vector from TS 29.244 Rel-15
// §8.2.8 Figure 8.2.8-1 / §8.2.9 Figure 8.2.9-1: Type=26/27, 10-byte
// value = 5-byte UL | 5-byte DL, each kbps as a big-endian unsigned
// integer.
func TestMBRGBRWireFormat(t *testing.T) {
	rate := ie.BitRate{UL: 1000, DL: 2000} // 1000=0x03E8, 2000=0x07D0
	wantValue := []byte{0x00, 0x00, 0x00, 0x03, 0xE8, 0x00, 0x00, 0x00, 0x07, 0xD0}

	gotMBR := ie.NewMBR(rate).Marshal()
	wantMBR := append([]byte{0x00, 0x1A, 0x00, 0x0A}, wantValue...)
	if !bytes.Equal(gotMBR, wantMBR) {
		t.Fatalf("NewMBR.Marshal() = % x, want % x", gotMBR, wantMBR)
	}
	decodedMBR, err := (&ie.IE{Type: ie.TypeMBR, Value: gotMBR[4:]}).MBRValue()
	if err != nil || decodedMBR != rate {
		t.Fatalf("MBRValue = %+v err=%v, want %+v", decodedMBR, err, rate)
	}

	gotGBR := ie.NewGBR(rate).Marshal()
	wantGBR := append([]byte{0x00, 0x1B, 0x00, 0x0A}, wantValue...)
	if !bytes.Equal(gotGBR, wantGBR) {
		t.Fatalf("NewGBR.Marshal() = % x, want % x", gotGBR, wantGBR)
	}
	decodedGBR, err := (&ie.IE{Type: ie.TypeGBR, Value: gotGBR[4:]}).GBRValue()
	if err != nil || decodedGBR != rate {
		t.Fatalf("GBRValue = %+v err=%v, want %+v", decodedGBR, err, rate)
	}
}

// TestSDFFilterWireFormat derives the golden vector from TS 29.244 Rel-15
// §8.2.5 Figure 8.2.5-1 (Type=23=0x17; octet 5 flags "Spare | Spare |
// Spare | BID | FL | SPI | TTC | FD" with FD = bit 1; octet 6 Spare;
// "Length of Flow Description"; then the Flow Description) and TS 29.212
// §5.4.2's IPFilterRule text ("permit", "out", decimal protocol or "ip",
// remote "any" or address, local "assigned").
func TestSDFFilterWireFormat(t *testing.T) {
	const fd = "permit out 17 from any 5060 to assigned"
	f := ie.SDFFilter{Protocol: 17, RemotePort: 5060}
	got := ie.NewSDFFilter(f).Marshal()
	want := append([]byte{0x00, 0x17, 0x00, byte(4 + len(fd)), 0x01, 0x00, 0x00, byte(len(fd))}, fd...)
	if !bytes.Equal(got, want) {
		t.Fatalf("NewSDFFilter(%+v).Marshal() = % x, want % x", f, got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeSDFFilter, Value: got[4:]}).SDFFilterValue()
	if err != nil || decoded != f {
		t.Fatalf("SDFFilterValue = %+v err=%v, want %+v", decoded, err, f)
	}

	for _, c := range []struct {
		f  ie.SDFFilter
		fd string
	}{
		{ie.SDFFilter{}, "permit out ip from any to assigned"},
		{ie.SDFFilter{Protocol: 6, Remote: netip.MustParsePrefix("192.0.2.0/24"), RemotePort: 80, RemotePortHigh: 88, LocalPort: 1024, LocalPortHigh: 65535},
			"permit out 6 from 192.0.2.0/24 80-88 to assigned 1024-65535"},
		{ie.SDFFilter{Protocol: 17, Remote: netip.MustParsePrefix("2001:db8::53/128"), RemotePort: 53},
			"permit out 17 from 2001:db8::53 53 to assigned"},
	} {
		if got := c.f.FlowDescription(); got != c.fd {
			t.Fatalf("FlowDescription(%+v) = %q, want %q", c.f, got, c.fd)
		}
		raw := ie.NewSDFFilter(c.f).Marshal()
		back, err := (&ie.IE{Type: ie.TypeSDFFilter, Value: raw[4:]}).SDFFilterValue()
		if err != nil || back != c.f {
			t.Fatalf("SDFFilterValue(%q) = %+v err=%v, want %+v", c.fd, back, err, c.f)
		}
	}
}

func sdfValue(flags byte, fd string) []byte {
	return append([]byte{flags, 0x00, byte(len(fd) >> 8), byte(len(fd))}, fd...)
}

// TestSDFFilterValue_RejectsUnsupportedVariants covers every rejection
// path SDFFilterValue documents, per C17's "exercise every spec-defined
// flag state" applied to octet 5's FD/TTC/SPI/FL/BID bits, and TS 29.212
// §5.4.2's restrictions on the Flow Description.
func TestSDFFilterValue_RejectsUnsupportedVariants(t *testing.T) {
	const ok = "permit out 17 from any 5060 to assigned"
	cases := []struct {
		name string
		v    []byte
	}{
		{"empty", nil},
		{"FD bit not set", sdfValue(0x00, ok)},
		{"TTC bit set", sdfValue(0x03, ok)},
		{"SPI bit set", sdfValue(0x05, ok)},
		{"FL bit set", sdfValue(0x09, ok)},
		{"BID bit set", sdfValue(0x11, ok)},
		{"missing length octets", []byte{0x01, 0x00}},
		{"declared length exceeds actual", append([]byte{0x01, 0x00, 0x00, byte(len(ok) + 1)}, ok...)},
		{"not IPFilterRule text", sdfValue(0x01, "\x11\x13\xc4")},
		{"deny", sdfValue(0x01, "deny out 17 from any 5060 to assigned")},
		{"direction in", sdfValue(0x01, "permit in 17 from assigned to any 5060")},
		{"port list", sdfValue(0x01, "permit out 17 from any 53,5060 to assigned")},
		{"destination address", sdfValue(0x01, "permit out 17 from any to 10.0.0.1")},
		{"options", sdfValue(0x01, "permit out 6 from any to assigned established")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := (&ie.IE{Type: ie.TypeSDFFilter, Value: c.v}).SDFFilterValue()
			if err == nil {
				t.Fatalf("SDFFilterValue(% x) = nil error, want a rejection", c.v)
			}
		})
	}
}

// TestTransportLevelMarkingWireFormat derives the golden vector from TS
// 29.244 Rel-15 §8.2.12 Figure 8.2.12-1: Type=30 (0x1E), 2-byte value =
// DSCP in the ToS/Traffic-Class byte's upper 6 bits | fixed mask 0xFC.
// DSCP 46 (0x2E, EF/voice) -> octet 1 = 0x2E<<2 = 0xB8.
func TestTransportLevelMarkingWireFormat(t *testing.T) {
	got := ie.NewTransportLevelMarking(46).Marshal()
	want := []byte{0x00, 0x1E, 0x00, 0x02, 0xB8, 0xFC}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewTransportLevelMarking(46).Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeTransportLevelMarking, Value: got[4:]}).TransportLevelMarkingValue()
	if err != nil || decoded != 46 {
		t.Fatalf("TransportLevelMarkingValue = %d err=%v, want 46", decoded, err)
	}
	// DSCP 0 with all bits set in the byte otherwise (ECN bits present in
	// a real packet's ToS byte) is out of this IE's own scope — this IE
	// only ever carries the DSCP+fixed-mask pair, never a live packet's
	// ToS byte, so a boundary check on DSCP=63 (max 6-bit value) is the
	// relevant C17 case here.
	got2 := ie.NewTransportLevelMarking(63).Marshal()
	want2 := []byte{0x00, 0x1E, 0x00, 0x02, 0xFC, 0xFC}
	if !bytes.Equal(got2, want2) {
		t.Fatalf("NewTransportLevelMarking(63).Marshal() = % x, want % x", got2, want2)
	}
}

// TestHeaderEnrichmentWireFormat is a golden-byte test derived by hand
// from TS 29.244 Rel-15 Figure 8.2.67-1 (not from the encoder's own
// output, per C6/C14): Type=98 (0x0062), then value = [Header Type
// (1 octet, low 5 bits)] [Name Length] [Name] [Value Length] [Value].
// Header Type=HTTP(0), Name="X-MSISDN" (8 octets), Value="1234" (4
// octets): value length = 1+1+8+1+4 = 15 (0x0F).
func TestHeaderEnrichmentWireFormat(t *testing.T) {
	got := ie.NewHeaderEnrichment(ie.HeaderTypeHTTP, "X-MSISDN", "1234").Marshal()
	want := []byte{
		0x00, 0x62, // Type = 98
		0x00, 0x0F, // Length = 15
		0x00,                                   // Header Type = HTTP(0), spare bits 8-6 zero
		0x08,                                   // Length of Header Field Name = 8
		'X', '-', 'M', 'S', 'I', 'S', 'D', 'N', // Header Field Name
		0x04,               // Length of Header Field Value = 4
		'1', '2', '3', '4', // Header Field Value
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewHeaderEnrichment(...).Marshal() = % x, want % x", got, want)
	}
	decoded, err := (&ie.IE{Type: ie.TypeHeaderEnrichment, Value: got[4:]}).HeaderEnrichmentValue()
	if err != nil {
		t.Fatalf("HeaderEnrichmentValue: %v", err)
	}
	if decoded.HeaderType != ie.HeaderTypeHTTP || decoded.Name != "X-MSISDN" || decoded.Value != "1234" {
		t.Fatalf("HeaderEnrichmentValue = %+v, want {HeaderType:0 Name:X-MSISDN Value:1234}", decoded)
	}
}

// TestHeaderEnrichmentValue_TruncatedName/Value prove the parser rejects
// truncated Header Field Name/Value regions rather than reading past the
// declared length or panicking (C20-adjacent — this is exactly the shape
// FuzzParseIEs's seed corpus below also exercises).
func TestHeaderEnrichmentValue_TruncatedName(t *testing.T) {
	// Header Type=0, NameLen=8 but only 3 bytes of name follow.
	v := []byte{0x00, 0x08, 'X', '-', 'M'}
	if _, err := (&ie.IE{Type: ie.TypeHeaderEnrichment, Value: v}).HeaderEnrichmentValue(); err == nil {
		t.Fatal("HeaderEnrichmentValue accepted a truncated Header Field Name, want error")
	}
}

func TestHeaderEnrichmentValue_TruncatedValue(t *testing.T) {
	// Header Type=0, NameLen=1, Name="X", ValueLen=4 but only 1 byte follows.
	v := []byte{0x00, 0x01, 'X', 0x04, '1'}
	if _, err := (&ie.IE{Type: ie.TypeHeaderEnrichment, Value: v}).HeaderEnrichmentValue(); err == nil {
		t.Fatal("HeaderEnrichmentValue accepted a truncated Header Field Value, want error")
	}
}

// TestCreateQERGroupedRoundTrip verifies the Create QER grouped IE
// (Type=7, TS 29.244 Rel-15 Table 7.5.2.5-1) carries QER ID, Gate Status,
// and MBR children correctly.
func TestCreateQERGroupedRoundTrip(t *testing.T) {
	qer := ie.NewCreateQER(
		ie.NewQERID(1),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}),
		ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000}),
	)
	parsed, err := ie.ParseIEs(qer.Marshal())
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseIEs: %v (n=%d)", err, len(parsed))
	}
	children, err := parsed[0].Children()
	if err != nil || len(children) != 3 {
		t.Fatalf("Children: %v (n=%d)", err, len(children))
	}
	idIE := ie.Find(children, ie.TypeQERID)
	if idIE == nil {
		t.Fatal("QER ID child not found")
	}
	if id, err := idIE.QERIDValue(); err != nil || id != 1 {
		t.Fatalf("QERIDValue = %d err=%v, want 1", id, err)
	}
}

// TestUpdateQERGroupedRoundTrip verifies Update QER (Stage C Phase 9b, TS
// 29.244 Rel-15 Table 7.5.4.5-1, type=14) — both the golden type-number
// bytes (C14, not just round-trip) and the partial-update contract: only
// present fields (here, just Gate Status — MBR/GBR deliberately omitted)
// are carried, per the table's NOTE 1 ("The IEs which do not need to be
// modified shall not be included in the Update QER IE").
func TestUpdateQERGroupedRoundTrip(t *testing.T) {
	uqer := ie.NewUpdateQER(
		ie.NewQERID(1),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateClosed, DL: ie.GateOpen}),
	)
	raw := uqer.Marshal()
	// Type=14 (0x000E), big-endian, per Table 8.1.2-1's "Update QER IE
	// Type = 14 (decimal)".
	if raw[0] != 0x00 || raw[1] != 0x0E {
		t.Fatalf("Update QER type bytes = %#02x %#02x, want 0x00 0x0E", raw[0], raw[1])
	}
	parsed, err := ie.ParseIEs(raw)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseIEs: %v (n=%d)", err, len(parsed))
	}
	if parsed[0].Type != ie.TypeUpdateQER {
		t.Fatalf("parsed Type = %d, want %d", parsed[0].Type, ie.TypeUpdateQER)
	}
	children, err := parsed[0].Children()
	if err != nil || len(children) != 2 {
		t.Fatalf("Children: %v (n=%d), want 2 (QER ID, Gate Status only — no MBR/GBR)", err, len(children))
	}
	if ie.Find(children, ie.TypeMBR) != nil || ie.Find(children, ie.TypeGBR) != nil {
		t.Fatal("Update QER carried MBR/GBR that was never set — violates the table's NOTE 1")
	}
	gateIE := ie.Find(children, ie.TypeGateStatus)
	if gateIE == nil {
		t.Fatal("Gate Status child not found")
	}
	gate, err := gateIE.GateStatusValue()
	if err != nil || gate.UL != ie.GateClosed || gate.DL != ie.GateOpen {
		t.Fatalf("GateStatusValue = %+v err=%v, want {UL:Closed DL:Open}", gate, err)
	}
}

// TestGroupedIERoundTrip verifies grouped IE encoding/decoding (Type |
// Length | concatenated child IEs, no instance field — see the package
// doc comment on why C10 doesn't apply here).
func TestGroupedIERoundTrip(t *testing.T) {
	pdi := ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose())
	createPDR := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), pdi, ie.NewFARID(1))

	raw := createPDR.Marshal()
	parsed, err := ie.ParseIEs(raw)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseIEs: %v (n=%d)", err, len(parsed))
	}
	children, err := parsed[0].Children()
	if err != nil || len(children) != 4 {
		t.Fatalf("Children: %v (n=%d)", err, len(children))
	}
	pdiChild := ie.Find(children, ie.TypePDI)
	if pdiChild == nil {
		t.Fatal("PDI child not found")
	}
	pdiChildren, err := pdiChild.Children()
	if err != nil || len(pdiChildren) != 2 {
		t.Fatalf("PDI Children: %v (n=%d)", err, len(pdiChildren))
	}
}

// TestParseIEs_Truncated verifies malformed-input handling (safe error,
// not a panic) for both a truncated IE header and a declared length that
// exceeds the remaining bytes.
func TestParseIEs_Truncated(t *testing.T) {
	cases := [][]byte{
		{0x00, 0x13, 0x00},             // 3 bytes: header itself truncated
		{0x00, 0x13, 0x00, 0x05, 0x01}, // declares 5 value bytes, has 1
	}
	for i, b := range cases {
		if _, err := ie.ParseIEs(b); err == nil {
			t.Fatalf("case %d: ParseIEs(% x) succeeded, want error", i, b)
		}
	}
}

// FuzzParseIEs seeds from this file's golden wire vectors per rule C20.
func FuzzParseIEs(f *testing.F) {
	seeds := [][]byte{
		ie.NewCause(ie.CauseRequestAccepted).Marshal(),
		ie.NewNodeIDIPv4(netip.MustParseAddr("10.0.0.1")).Marshal(),
		ie.NewFTEIDChoose().Marshal(),
		ie.NewFTEIDv4(0xDEADBEEF, netip.MustParseAddr("192.0.2.1")).Marshal(),
		ie.NewFSEID(1, netip.MustParseAddr("172.16.0.9")).Marshal(),
		ie.NewUEIPAddressDest(netip.MustParseAddr("10.45.0.7")).Marshal(),
		// Stage E Phase 13: IPv6 and dual-stack UE IP Address.
		ie.NewUEIPAddressDestV6(netip.MustParseAddr("2001:db8:45::1")).Marshal(),
		ie.NewUEIPAddressDestV4V6(netip.MustParseAddr("10.45.0.7"), netip.MustParseAddr("2001:db8:45::1")).Marshal(),
		ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, 1, netip.MustParseAddr("203.0.113.5")).Marshal(),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEIDChoose()), ie.NewFARID(1)).Marshal(),
		ie.NewNetworkInstance("internet").Marshal(),
		ie.NewNetworkInstance("").Marshal(),
		ie.NewQERID(1).Marshal(),
		ie.NewQERCorrelationID(1).Marshal(),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateClosed, DL: ie.GateOpen}).Marshal(),
		ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000}).Marshal(),
		ie.NewGBR(ie.BitRate{UL: 64, DL: 32}).Marshal(),
		ie.NewTransportLevelMarking(46).Marshal(),
		// Stage G Phase 15 (N4): QFI, including a spare-bits-set case.
		ie.NewQFI(9).Marshal(),
		ie.NewQFI(63).Marshal(),
		(&ie.IE{Type: ie.TypeQFI, Value: []byte{0xFF}}).Marshal(),
		(&ie.IE{Type: ie.TypeQFI, Value: []byte{}}).Marshal(),
		// Stage F Phase 14:
		ie.NewHeaderEnrichment(ie.HeaderTypeHTTP, "X-WAP-Network-Client-MSISDN", "15551234567").Marshal(),
		ie.NewHeaderEnrichment(ie.HeaderTypeHTTP, "", "").Marshal(),
		{0x00, 0x62, 0x00, 0x02, 0x00, 0x08}, // Header Enrichment: NameLen=8 but no name/value bytes follow (truncated)
		ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}), ie.NewMBR(ie.BitRate{UL: 1000, DL: 2000})).Marshal(),
		ie.NewSDFFilter(ie.SDFFilter{Protocol: 17, RemotePort: 5060}).Marshal(),
		// Audit C-4:
		ie.NewSDFFilter(ie.SDFFilter{Protocol: 6, Remote: netip.MustParsePrefix("192.0.2.0/24"), RemotePort: 80, RemotePortHigh: 88, LocalPort: 1024, LocalPortHigh: 65535}).Marshal(),
		ie.NewRedirectInformation(ie.RedirectInformation{AddressType: ie.RedirectAddressIPv4AndIPv6, Address: "192.0.2.1", OtherAddress: "2001:db8::1"}).Marshal(),
		ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(1), ie.NewFTEIDChoose()).Marshal(),
		ie.NewCreatedTrafficEndpoint(ie.NewTrafficEndpointID(1), ie.NewFTEIDv4(0x1234, netip.MustParseAddr("192.0.2.1"))).Marshal(),
		ie.NewRemoveTrafficEndpoint(ie.NewTrafficEndpointID(1)).Marshal(),
		ie.NewUPFunctionFeatures(ie.UPFunctionFeaturesQUOAC | ie.UPFunctionFeaturesPDIU | ie.UPFunctionFeaturesTREU).Marshal(),
		// URR (Stage C Phase 10):
		ie.NewURRID(1).Marshal(),
		ie.NewMeasurementMethodVolume().Marshal(),
		ie.NewReportingTriggersVolume().Marshal(),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: 90_000_000}).Marshal(),
		ie.NewVolumeQuota(ie.Volume{HasUL: true, UL: 1, HasDL: true, DL: 2}).Marshal(),
		ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, HasUL: true, HasDL: true, Total: 1, UL: 2, DL: 3}).Marshal(),
		ie.NewReportTypeUsageReport().Marshal(),
		ie.NewUsageReportTrigger(ie.UsageReportTrigger{VolumeThreshold: true, VolumeQuota: true}).Marshal(),
		ie.NewURSEQN(0).Marshal(),
		ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethodVolume(), ie.NewReportingTriggersVolume()).Marshal(),
		ie.NewUsageReport(ie.NewURRID(1), ie.NewURSEQN(0), ie.NewUsageReportTrigger(ie.UsageReportTrigger{VolumeThreshold: true}), ie.NewVolumeMeasurement(ie.Volume{HasTotal: true, Total: 1})).Marshal(),
		{},
		{0x00, 0x13, 0x00},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseIEs panicked on % x: %v", data, r)
			}
		}()
		_, _ = ie.ParseIEs(data)
	})
}

// FuzzSDFFilterValue seeds from TestSDFFilterWireFormat's golden vectors
// and TestSDFFilterValue_RejectsUnsupportedVariants' known-bad inputs, per
// C20 — SDFFilterValue has more conditional branches (flag-bit checks,
// declared-vs-actual length checks) than this package's simpler fixed-
// width decoders, so unlike those it gets its own dedicated fuzz target,
// matching internal/gtpv2/tft.FuzzParse's precedent for a
// similarly-branching untrusted-input parser.
func FuzzSDFFilterValue(f *testing.F) {
	seeds := [][]byte{
		sdfValue(0x01, "permit out 17 from any 5060 to assigned"),
		sdfValue(0x01, "permit out ip from any to assigned"),
		sdfValue(0x01, "permit out 6 from 192.0.2.0/24 80-88 to assigned 1024-65535"),
		sdfValue(0x01, "permit out 17 from 2001:db8::53 53 to assigned"),
		nil,
		{},
		{0x00},
		{0x01},
		sdfValue(0x03, "permit out 17 from any 5060 to assigned"),
		sdfValue(0x11, "permit out 17 from any 5060 to assigned"),
		{0x01, 0x00, 0x00, 0x05, 0x11, 0x13, 0xC4},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("SDFFilterValue panicked on % x: %v", data, r)
			}
		}()
		_, _ = (&ie.IE{Type: ie.TypeSDFFilter, Value: data}).SDFFilterValue()
	})
}

// TestFailedRuleIDWireFormat: golden bytes from TS 29.244 Rel-15 Figure
// 8.2.80-1 (Type 114 = 0x0072; octet 5 Rule ID Type per Table 8.2.80-1;
// Rule ID value at the rule's own ID width — PDR ID 2 octets, FAR/QER/URR
// ID 4 octets, BAR ID 1 octet).
func TestFailedRuleIDWireFormat(t *testing.T) {
	cases := []struct {
		name     string
		ruleType uint8
		id       uint32
		want     []byte
	}{
		{"PDR 1", ie.RuleIDTypePDR, 1, []byte{0x00, 0x72, 0x00, 0x03, 0x00, 0x00, 0x01}},
		{"FAR 5", ie.RuleIDTypeFAR, 5, []byte{0x00, 0x72, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x05}},
		{"QER 2", ie.RuleIDTypeQER, 2, []byte{0x00, 0x72, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x02}},
		{"URR 0x01020304", ie.RuleIDTypeURR, 0x01020304, []byte{0x00, 0x72, 0x00, 0x05, 0x03, 0x01, 0x02, 0x03, 0x04}},
		{"BAR 9", ie.RuleIDTypeBAR, 9, []byte{0x00, 0x72, 0x00, 0x02, 0x04, 0x09}},
	}
	for _, c := range cases {
		got := ie.NewFailedRuleID(c.ruleType, c.id).Marshal()
		if !bytes.Equal(got, c.want) {
			t.Fatalf("%s: % x, want % x", c.name, got, c.want)
		}
		rt, id, err := (&ie.IE{Type: ie.TypeFailedRuleID, Value: got[4:]}).FailedRuleIDValue()
		if err != nil || rt != c.ruleType || id != c.id {
			t.Fatalf("%s decode: type=%d id=%d err=%v", c.name, rt, id, err)
		}
	}
	// Spare bits 8-6 of octet 5 are not part of the Rule ID Type.
	if rt, _, err := (&ie.IE{Type: ie.TypeFailedRuleID, Value: []byte{0xE0, 0x00, 0x07}}).FailedRuleIDValue(); err != nil || rt != ie.RuleIDTypePDR {
		t.Fatalf("spare bits leaked into Rule ID Type: %d %v", rt, err)
	}
	for _, bad := range [][]byte{nil, {0x00, 0x01}, {0x01, 0, 0, 0}, {0x04}} {
		if _, _, err := (&ie.IE{Type: ie.TypeFailedRuleID, Value: bad}).FailedRuleIDValue(); err == nil {
			t.Fatalf("truncated % x accepted", bad)
		}
	}
}

func FuzzFailedRuleIDValue(f *testing.F) {
	for _, s := range [][]byte{{0x00, 0x00, 0x01}, {0x01, 0, 0, 0, 5}, {0x04, 9}, {}, {0xFF}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v []byte) {
		_, _, _ = (&ie.IE{Type: ie.TypeFailedRuleID, Value: v}).FailedRuleIDValue()
	})
}
