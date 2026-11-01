package ie_test

import (
	"bytes"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
)

// TestRedirectInformationWireFormat: golden bytes from TS 29.244 Rel-15
// Figure 8.2.20-1 (Type 38 = 0x0026; octet 5 spare bits 8-5 and Redirect
// Address Type bits 4-1; octets 6-7 Redirect Server Address Length; the
// address; for type 4 the Other Redirect Server Address Length and
// address) and Table 8.2.20-1's type values.
func TestRedirectInformationWireFormat(t *testing.T) {
	for _, c := range []struct {
		name string
		r    ie.RedirectInformation
		want []byte
	}{
		{"URL", ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://a/"},
			append([]byte{0x00, 0x26, 0x00, 0x0C, 0x02, 0x00, 0x09}, "http://a/"...)},
		{"IPv4", ie.RedirectInformation{AddressType: ie.RedirectAddressIPv4, Address: "192.0.2.1"},
			append([]byte{0x00, 0x26, 0x00, 0x0C, 0x00, 0x00, 0x09}, "192.0.2.1"...)},
		{"IPv6", ie.RedirectInformation{AddressType: ie.RedirectAddressIPv6, Address: "2001:db8::1"},
			append([]byte{0x00, 0x26, 0x00, 0x0E, 0x01, 0x00, 0x0B}, "2001:db8::1"...)},
		{"SIP URI", ie.RedirectInformation{AddressType: ie.RedirectAddressSIPURI, Address: "sip:a@b"},
			append([]byte{0x00, 0x26, 0x00, 0x0A, 0x03, 0x00, 0x07}, "sip:a@b"...)},
		{"IPv4 and IPv6", ie.RedirectInformation{AddressType: ie.RedirectAddressIPv4AndIPv6, Address: "192.0.2.1", OtherAddress: "2001:db8::1"},
			append(append([]byte{0x00, 0x26, 0x00, 0x19, 0x04, 0x00, 0x09}, "192.0.2.1"...), append([]byte{0x00, 0x0B}, "2001:db8::1"...)...)},
	} {
		got := ie.NewRedirectInformation(c.r).Marshal()
		if !bytes.Equal(got, c.want) {
			t.Fatalf("%s: % x, want % x", c.name, got, c.want)
		}
		back, err := (&ie.IE{Type: ie.TypeRedirectInformation, Value: got[4:]}).RedirectInformationValue()
		if err != nil || back != c.r {
			t.Fatalf("%s decode: %+v %v", c.name, back, err)
		}
	}
	// Spare bits 8-5 are not part of the address type.
	if r, err := (&ie.IE{Type: ie.TypeRedirectInformation, Value: []byte{0xF2, 0x00, 0x01, 'x'}}).RedirectInformationValue(); err != nil || r.AddressType != ie.RedirectAddressURL {
		t.Fatalf("spare bits leaked: %+v %v", r, err)
	}
	for _, bad := range [][]byte{
		nil, {0x02}, {0x02, 0x00},
		{0x02, 0x00, 0x05, 'a'},             // truncated address
		{0x05, 0x00, 0x00},                  // spare type value
		{0x04, 0x00, 0x01, 'a'},             // type 4 without the other address
		{0x04, 0x00, 0x01, 'a', 0x00, 0x03}, // other address truncated
	} {
		if r, err := (&ie.IE{Type: ie.TypeRedirectInformation, Value: bad}).RedirectInformationValue(); err == nil {
			t.Fatalf("% x accepted as %+v", bad, r)
		}
	}
}

// TestTrafficEndpointWireFormat: Figure 8.2.92-1 (Type 131 = 0x0083, one
// octet "Traffic Endpoint ID value") and the grouped types 127/128/130
// (Table 8.1.2-1).
func TestTrafficEndpointWireFormat(t *testing.T) {
	if got, want := ie.NewTrafficEndpointID(7).Marshal(), []byte{0x00, 0x83, 0x00, 0x01, 0x07}; !bytes.Equal(got, want) {
		t.Fatalf("Traffic Endpoint ID: % x, want % x", got, want)
	}
	if id, err := (&ie.IE{Type: ie.TypeTrafficEndpointID, Value: []byte{7}}).TrafficEndpointIDValue(); err != nil || id != 7 {
		t.Fatalf("TrafficEndpointIDValue = %d %v", id, err)
	}
	if _, err := (&ie.IE{Type: ie.TypeTrafficEndpointID}).TrafficEndpointIDValue(); err == nil {
		t.Fatal("empty Traffic Endpoint ID accepted")
	}
	for _, c := range []struct {
		g    *ie.IE
		want uint16
	}{
		{ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(1), ie.NewFTEIDChoose()), 127},
		{ie.NewCreatedTrafficEndpoint(ie.NewTrafficEndpointID(1)), 128},
		{ie.NewRemoveTrafficEndpoint(ie.NewTrafficEndpointID(1)), 130},
	} {
		raw := c.g.Marshal()
		if typ := uint16(raw[0])<<8 | uint16(raw[1]); typ != c.want {
			t.Fatalf("grouped type %d, want %d", typ, c.want)
		}
		children, err := c.g.Children()
		if err != nil || ie.Find(children, ie.TypeTrafficEndpointID) == nil {
			t.Fatalf("type %d children: %v", c.want, err)
		}
	}
}

// TestUPFunctionFeaturesWireFormat: Figure 8.2.25-1 "5 to 6 |
// Supported-Features", bits from Table 8.2.25-1 (octet/bit).
func TestUPFunctionFeaturesWireFormat(t *testing.T) {
	for _, c := range []struct {
		f    ie.UPFeatures
		want []byte
	}{
		{ie.UPFunctionFeaturesFTUP, []byte{0x10, 0x00}},  // 5/5
		{ie.UPFunctionFeaturesHEEU, []byte{0x40, 0x00}},  // 5/7
		{ie.UPFunctionFeaturesTREU, []byte{0x80, 0x00}},  // 5/8
		{ie.UPFunctionFeaturesPDIU, []byte{0x00, 0x02}},  // 6/2
		{ie.UPFunctionFeaturesQUOAC, []byte{0x00, 0x08}}, // 6/4
	} {
		got := ie.NewUPFunctionFeatures(c.f).Marshal()
		if want := append([]byte{0x00, 0x2B, 0x00, 0x02}, c.want...); !bytes.Equal(got, want) {
			t.Fatalf("%#04x: % x, want % x", c.f, got, want)
		}
		if back, err := (&ie.IE{Type: ie.TypeUPFunctionFeatures, Value: got[4:]}).UPFunctionFeaturesValue(); err != nil || back != c.f {
			t.Fatalf("%#04x decode: %#04x %v", c.f, back, err)
		}
	}
	// A one-octet IE from an older peer has no octet-6 features.
	if f, err := (&ie.IE{Type: ie.TypeUPFunctionFeatures, Value: []byte{0x10}}).UPFunctionFeaturesValue(); err != nil || f != ie.UPFunctionFeaturesFTUP {
		t.Fatalf("one-octet decode: %#04x %v", f, err)
	}
}

func FuzzRedirectInformationValue(f *testing.F) {
	for _, r := range []ie.RedirectInformation{
		{AddressType: ie.RedirectAddressURL, Address: "http://portal.example/topup"},
		{AddressType: ie.RedirectAddressIPv4AndIPv6, Address: "192.0.2.1", OtherAddress: "2001:db8::1"},
	} {
		f.Add(ie.NewRedirectInformation(r).Value)
	}
	f.Add([]byte{0x04, 0x00, 0x01, 'a', 0x00, 0x03})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := (&ie.IE{Type: ie.TypeRedirectInformation, Value: data}).RedirectInformationValue()
		if err != nil {
			return
		}
		back, err := (&ie.IE{Type: ie.TypeRedirectInformation, Value: ie.NewRedirectInformation(r).Value}).RedirectInformationValue()
		if err != nil || back != r {
			t.Fatalf("round trip of % x: %+v %v", data, back, err)
		}
	})
}
