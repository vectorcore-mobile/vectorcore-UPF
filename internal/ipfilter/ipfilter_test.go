package ipfilter

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		in   string
		want Rule
	}{
		// TS 29.212 §5.4.2 shape.
		{"permit out 17 from 10.0.0.53 53 to assigned", Rule{
			Action: Permit, Dir: Out, Proto: 17,
			Src: Endpoint{Prefix: netip.MustParsePrefix("10.0.0.53/32"), Ports: []PortRange{{53, 53}}},
			Dst: Endpoint{Assigned: true},
		}},
		{"permit out ip from any to assigned", Rule{
			Action: Permit, Dir: Out, Src: Endpoint{Any: true}, Dst: Endpoint{Assigned: true},
		}},
		// RFC 6733 §4.3 example address form and port lists/ranges.
		{"deny in 6 from assigned 1024-65535 to 192.0.2.0/24 80,443", Rule{
			Action: Deny, Dir: In, Proto: 6,
			Src: Endpoint{Assigned: true, Ports: []PortRange{{1024, 65535}}},
			Dst: Endpoint{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Ports: []PortRange{{80, 80}, {443, 443}}},
		}},
		{"permit in ip from assigned to 2001:db8::/32", Rule{
			Action: Permit, Dir: In,
			Src: Endpoint{Assigned: true}, Dst: Endpoint{Prefix: netip.MustParsePrefix("2001:db8::/32")},
		}},
	} {
		got, err := Parse(c.in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.in, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("Parse(%q) = %+v, want %+v", c.in, got, c.want)
		}
		again, err := Parse(got.String())
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("Parse(String()) of %q = %+v, %v (String %q)", c.in, again, err, got.String())
		}
	}
}

func TestParse_Rejects(t *testing.T) {
	for _, in := range []string{
		"",
		"allow out ip from any to assigned",
		"permit both ip from any to assigned",
		"permit out tcp from any to assigned",
		"permit out ip to any from assigned",
		"permit out 6 from !10.0.0.1 to assigned",   // invert modifier
		"permit out 6 from any to assigned setup",   // options
		"permit out 6 from 10.0.0.1/24 to assigned", // bits beyond the mask
		"permit out 1 from any 80 to assigned",      // ports with ICMP
		"permit out 6 from any 90-80 to assigned",   // reversed range
		"permit out 6 from any 70000 to assigned",   // port overflow
		"permit out 6 from any 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17 to assigned", // too many ranges
		"permit out 6 from fe80::1%eth0 to assigned",
	} {
		if r, err := Parse(in); err == nil {
			t.Fatalf("Parse(%q) = %+v, want an error", in, r)
		}
	}
}

func TestRemoteLocal(t *testing.T) {
	in, _ := Parse("permit in 6 from assigned to 10.1.1.1 80")
	if !in.Local().Assigned || in.Remote().Prefix.Addr() != netip.MustParseAddr("10.1.1.1") {
		t.Fatalf("in rule: local %+v remote %+v", in.Local(), in.Remote())
	}
	out, _ := Parse("permit out 6 from 10.1.1.1 80 to assigned")
	if !out.Local().Assigned || out.Remote().Ports[0].Lo != 80 {
		t.Fatalf("out rule: local %+v remote %+v", out.Local(), out.Remote())
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"permit out 17 from 10.0.0.53 53 to assigned",
		"permit out ip from any to assigned",
		"deny in 6 from assigned 1024-65535 to 192.0.2.0/24 80,443",
		"permit in ip from assigned to 2001:db8::/32",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if err != nil {
			return
		}
		again, err := Parse(r.String())
		if err != nil {
			t.Fatalf("Parse(%q).String() = %q does not parse: %v", s, r.String(), err)
		}
		if !reflect.DeepEqual(again, r) {
			t.Fatalf("round trip of %q: %+v != %+v", s, again, r)
		}
	})
}
