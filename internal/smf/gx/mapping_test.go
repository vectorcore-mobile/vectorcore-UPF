package gx

import "testing"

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

// TestParseFlowDescription covers the recognized IPFilterRule subset
// (TS 29.214 §5.4.2, referenced by TS 29.212 §5.3.53) — see
// ParseFlowDescription's doc comment for the exact grammar handled.
func TestParseFlowDescription(t *testing.T) {
	cases := []struct {
		name         string
		in           string
		wantOK       bool
		wantProto    uint8
		wantHasProto bool
		wantPort     uint16
		wantHasPort  bool
	}{
		{
			name: "udp with port", in: "permit out 17 from any to assigned 12345",
			wantOK: true, wantProto: 17, wantHasProto: true, wantPort: 12345, wantHasPort: true,
		},
		{
			name: "tcp with port range takes first", in: "permit out 6 from any to assigned 443-8443",
			wantOK: true, wantProto: 6, wantHasProto: true, wantPort: 443, wantHasPort: true,
		},
		{
			name: "ip wildcard protocol, no port", in: "permit out ip from any to assigned",
			wantOK: true, wantHasProto: false, wantHasPort: false,
		},
		{
			name: "inbound direction", in: "permit in 17 from any 5000 to assigned",
			wantOK: true, wantProto: 17, wantHasProto: true, wantHasPort: false,
		},
		{name: "empty string", in: "", wantOK: false},
		{name: "too short", in: "permit out 17 from any", wantOK: false},
		{name: "missing from keyword", in: "permit out 17 to assigned 80", wantOK: false},
		{name: "missing to keyword", in: "permit out 17 from any assigned 80", wantOK: false},
		{name: "non-numeric protocol", in: "permit out foo from any to assigned 80", wantOK: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			proto, hasProto, port, hasPort, ok := ParseFlowDescription(c.in)
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v", ok, c.wantOK)
			}
			if !ok {
				return
			}
			if hasProto != c.wantHasProto || (hasProto && proto != c.wantProto) {
				t.Errorf("protocol = (%d, %v), want (%d, %v)", proto, hasProto, c.wantProto, c.wantHasProto)
			}
			if hasPort != c.wantHasPort || (hasPort && port != c.wantPort) {
				t.Errorf("port = (%d, %v), want (%d, %v)", port, hasPort, c.wantPort, c.wantHasPort)
			}
		})
	}
}

// FuzzParseFlowDescription — C20: ParseFlowDescription parses content
// that originated from an external Diameter peer (the PCRF's
// Flow-Description AVP), extending this project's C20 rule (originally
// scoped to GTPv2-C/PFCP/GTP-U wire bytes) to this phase's first non-GTP
// wire-adjacent parser of untrusted peer content — see
// docs/compliance/phase9-gx-diameter-client.md.
func FuzzParseFlowDescription(f *testing.F) {
	seeds := []string{
		"permit out 17 from any to assigned 12345",
		"permit out 6 from any to assigned 443-8443",
		"permit out ip from any to assigned",
		"permit in 17 from any 5000 to assigned",
		"",
		"permit out 17 from any",
		"deny out 17 from any to assigned",
		"permit out 999999999999 from any to assigned 80",
		"permit out 17 from any to assigned -1",
		"a b c d e f g h i j k l m n o p",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		// Must never panic on arbitrary peer-supplied input.
		ParseFlowDescription(s)
	})
}
