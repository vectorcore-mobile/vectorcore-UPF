package gtpc

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/ipfilter"
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gy"
)

func mustRules(t *testing.T, ss ...string) []ipfilter.Rule {
	t.Helper()
	var out []ipfilter.Rule
	for _, s := range ss {
		r, err := ipfilter.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// TestExpandRules: RFC 6733 §4.3 "in" (from the terminal) rules become
// uplink rules and "out" rules downlink ones, both in TS 29.212 §5.4.2
// form (remote end = Flow Description source); port lists expand; a rule
// whose terminal end is not this UE never matches and is dropped.
func TestExpandRules(t *testing.T) {
	ue := netip.MustParseAddr("10.45.0.2")
	got, err := expandRules(mustRules(t,
		"permit in 17 from assigned 1024-65535 to 198.51.100.53 53",
		"deny out 6 from 203.0.113.0/24 80,443 to assigned",
		"permit in ip from 10.99.0.1 to any", // another terminal's address
		"permit out ip from assigned to any", // remote "assigned": meaningless
	), ue, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	want := []dataplane.AllowRule{
		{Uplink: true, Permit: true, Filter: pfcpie.SDFFilter{Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.53/32"), RemotePort: 53, LocalPort: 1024, LocalPortHigh: 65535}},
		{Filter: pfcpie.SDFFilter{Protocol: 6, Remote: netip.MustParsePrefix("203.0.113.0/24"), RemotePort: 80}},
		{Filter: pfcpie.SDFFilter{Protocol: 6, Remote: netip.MustParsePrefix("203.0.113.0/24"), RemotePort: 443}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rule %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	var many []string
	for i := 0; i <= dataplane.MaxAllowRules; i++ {
		many = append(many, "permit in ip from assigned to any")
	}
	if _, err := expandRules(mustRules(t, many...), ue, netip.Addr{}); err == nil {
		t.Fatal("allow-list longer than the dataplane supports accepted")
	}
}

func TestRedirectServerAddr(t *testing.T) {
	for _, c := range []struct {
		typ  uint32
		addr string
		want string
	}{
		{gy.RedirectAddressURL, "http://192.0.2.80:8080/topup", "192.0.2.80"},
		{gy.RedirectAddressURL, "http://[2001:db8::80]/", "2001:db8::80"},
		{gy.RedirectAddressURL, "http://topup.example/", ""},
		{gy.RedirectAddressIPv4, "192.0.2.81", "192.0.2.81"},
		{gy.RedirectAddressIPv6, "2001:db8::81", "2001:db8::81"},
		{gy.RedirectAddressSIPURI, "sip:192.0.2.82", ""},
	} {
		a, ok := redirectServerAddr(&gy.FinalUnit{RedirectAddressType: c.typ, RedirectAddress: c.addr})
		if (c.want == "") == ok || (ok && a != netip.MustParseAddr(c.want)) {
			t.Fatalf("redirectServerAddr(%d, %q) = %v, %v; want %q", c.typ, c.addr, a, ok, c.want)
		}
	}
}
