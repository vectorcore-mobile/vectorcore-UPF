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
	if err != nil || decoded != addr {
		t.Fatalf("UEIPAddressValue = %v err=%v, want %v", decoded, err, addr)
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
		ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, 1, netip.MustParseAddr("203.0.113.5")).Marshal(),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEIDChoose()), ie.NewFARID(1)).Marshal(),
		ie.NewNetworkInstance("internet").Marshal(),
		ie.NewNetworkInstance("").Marshal(),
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
