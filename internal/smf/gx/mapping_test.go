package gx

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/smf/policy"
)

func TestBpsToKbps(t *testing.T) {
	cases := []struct {
		bps  uint32
		want uint64
	}{
		{0, 0},
		{1000, 1},
		{1500, 2}, // rounds up
		{999, 1},  // rounds up
		{64000, 64},
		{2000000, 2000}, // 2 Mbps GBR, e.g. QCI 1 voice
	}
	for _, c := range cases {
		if got := bpsToKbps(c.bps); got != c.want {
			t.Errorf("bpsToKbps(%d) = %d, want %d", c.bps, got, c.want)
		}
	}
}

// TestFlowFromDescription (audit M-15): the remote end comes from "from"
// on an "out" rule and from "to" on an "in" rule (RFC 6733 §4.3: "in" is
// from the terminal, "out" is to the terminal); the UE ("assigned") side's
// ports are local ports.
func TestFlowFromDescription(t *testing.T) {
	cases := []struct {
		in   string
		want policy.Flow
		bad  bool
	}{
		{in: "permit out 17 from any to assigned 12345",
			want: policy.Flow{HasProtocol: true, Protocol: 17, LocalPortLo: 12345, LocalPortHi: 12345}},
		{in: "permit out 17 from 198.51.100.7 5060 to assigned 40000-40010",
			want: policy.Flow{HasProtocol: true, Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.7/32"),
				RemotePortLo: 5060, RemotePortHi: 5060, LocalPortLo: 40000, LocalPortHi: 40010}},
		{in: "permit in 6 from assigned 1024-65535 to 2001:db8::/32 443",
			want: policy.Flow{HasProtocol: true, Protocol: 6, Remote: netip.MustParsePrefix("2001:db8::/32"),
				RemotePortLo: 443, RemotePortHi: 443, LocalPortLo: 1024, LocalPortHi: 65535}},
		{in: "permit out ip from 10.1.2.0/24 to assigned",
			want: policy.Flow{Remote: netip.MustParsePrefix("10.1.2.0/24")}},
		{in: "permit out 17 from 10.1.2.3/24 to assigned", bad: true}, // host bits beyond the mask (ipfilter)
		{in: "deny out 17 from any to assigned", bad: true},
		{in: "permit out 17 from any 1,2 to assigned", bad: true},
		{in: "permit out 17 from any to assigned 0", bad: true},
		{in: "permit out 17 from any to assigned frag", bad: true},
		{in: "garbage", bad: true},
	}
	for _, c := range cases {
		got, err := FlowFromDescription(c.in)
		if c.bad {
			if err == nil {
				t.Errorf("%q: accepted as %+v", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q = %+v (%v), want %+v", c.in, got, err, c.want)
		}
	}
}

// FuzzFlowFromDescription — C20: FlowFromDescription parses content from
// the PCRF (a Gx Flow-Description AVP).
func FuzzFlowFromDescription(f *testing.F) {
	for _, s := range []string{
		"permit out 17 from any to assigned 12345",
		"permit out 17 from 198.51.100.7 5060 to assigned 40000-40010",
		"permit in 6 from assigned 1024-65535 to 2001:db8::/32 443",
		"permit out ip from 10.1.2.0/24 to assigned",
		"deny out 17 from any to assigned",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		fl, err := FlowFromDescription(s)
		if err != nil {
			return
		}
		if fl.RemotePortHi < fl.RemotePortLo || fl.LocalPortHi < fl.LocalPortLo {
			t.Fatalf("%q: inverted port range %+v", s, fl)
		}
	})
}
