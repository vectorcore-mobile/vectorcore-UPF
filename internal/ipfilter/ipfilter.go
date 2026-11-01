// Package ipfilter parses and formats the Diameter IPFilterRule text
// syntax (RFC 6733 §4.3, docs/specs/rfc6733.txt), which carries both a
// Gy Restriction-Filter-Rule (RFC 4006 §8.36) and, restricted further by
// TS 29.212 §5.4.2, the Flow Description of a PFCP SDF Filter (TS 29.244
// §8.2.5). See docs/compliance/c4-final-unit-indication.md.
//
// RFC 6733 §4.3: "IPFilterRule filters MUST follow the format:
// action dir proto from src to dst [options]". The subset parsed here is
// every field except options: a rule carrying options (frag, ipoptions,
// tcpoptions, established, setup, tcpflags, icmptypes) or the address
// invert modifier "!" is rejected rather than half-applied, so a caller
// never enforces a filter that is wider or narrower than the one sent.
package ipfilter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Action is the rule's action keyword. RFC 6733 §4.3: "permit - Allow
// packets that match the rule. deny - Drop packets that match the rule."
type Action uint8

const (
	Permit Action = iota
	Deny
)

// Direction is the rule's dir keyword. RFC 6733 §4.3: ""in" is from the
// terminal, "out" is to the terminal."
type Direction uint8

const (
	In Direction = iota
	Out
)

// PortRange is one port or port range, Lo <= Hi. RFC 6733 §4.3:
// "{port/port-port}[,ports[,...]] The '-' notation specifies a range of
// ports (including boundaries)."
type PortRange struct {
	Lo, Hi uint16
}

// Endpoint is one side (src or dst) of a rule. Exactly one of Any,
// Assigned or a valid Prefix is set. RFC 6733 §4.3: "The keyword "any" is
// 0.0.0.0/0 or the IPv6 equivalent. The keyword "assigned" is the address
// or set of addresses assigned to the terminal." No Ports means any port.
type Endpoint struct {
	Any      bool
	Assigned bool
	Prefix   netip.Prefix
	Ports    []PortRange
}

// Rule is one parsed IPFilterRule. Proto 0 is the "ip" keyword: "The
// "ip" keyword means any protocol will match."
type Rule struct {
	Action Action
	Dir    Direction
	Proto  uint8
	Src    Endpoint
	Dst    Endpoint
}

// maxPortRanges bounds a port list, so a hostile rule cannot expand into
// an unbounded number of dataplane filters. An engineering limit, not a
// spec value.
const maxPortRanges = 16

// Parse parses one IPFilterRule. Keywords are case-sensitive, as written
// in RFC 6733 §4.3.
func Parse(s string) (Rule, error) {
	f := strings.Fields(s)
	var r Rule
	if len(f) < 6 {
		return r, fmt.Errorf("ipfilter: %q: want \"action dir proto from src to dst\"", s)
	}
	switch f[0] {
	case "permit":
		r.Action = Permit
	case "deny":
		r.Action = Deny
	default:
		return r, fmt.Errorf("ipfilter: unknown action %q", f[0])
	}
	switch f[1] {
	case "in":
		r.Dir = In
	case "out":
		r.Dir = Out
	default:
		return r, fmt.Errorf("ipfilter: unknown direction %q", f[1])
	}
	if f[2] == "ip" {
		r.Proto = 0
	} else {
		p, err := strconv.ParseUint(f[2], 10, 8)
		if err != nil {
			return r, fmt.Errorf("ipfilter: protocol %q: want a decimal number or \"ip\"", f[2])
		}
		r.Proto = uint8(p)
	}
	if f[3] != "from" {
		return r, fmt.Errorf("ipfilter: want \"from\", got %q", f[3])
	}
	i := 4
	var err error
	if r.Src, i, err = parseEndpoint(f, i); err != nil {
		return r, fmt.Errorf("ipfilter: src: %w", err)
	}
	if i >= len(f) || f[i] != "to" {
		return r, fmt.Errorf("ipfilter: %q: want \"to\" after src", s)
	}
	if r.Dst, i, err = parseEndpoint(f, i+1); err != nil {
		return r, fmt.Errorf("ipfilter: dst: %w", err)
	}
	if i != len(f) {
		return r, fmt.Errorf("ipfilter: options are not supported: %q", strings.Join(f[i:], " "))
	}
	if r.Proto != 6 && r.Proto != 17 && r.Proto != 132 && (len(r.Src.Ports) > 0 || len(r.Dst.Ports) > 0) {
		// RFC 6733 §4.3: "With the TCP, UDP, and SCTP protocols, optional
		// ports may be specified".
		return r, fmt.Errorf("ipfilter: ports are only valid with TCP, UDP or SCTP (protocol %d)", r.Proto)
	}
	return r, nil
}

func parseEndpoint(f []string, i int) (Endpoint, int, error) {
	var e Endpoint
	if i >= len(f) {
		return e, i, fmt.Errorf("missing address")
	}
	a := f[i]
	switch {
	case strings.HasPrefix(a, "!"):
		return e, i, fmt.Errorf("the not modifier \"!\" is not supported")
	case a == "any":
		e.Any = true
	case a == "assigned":
		e.Assigned = true
	default:
		p, err := parsePrefix(a)
		if err != nil {
			return e, i, err
		}
		e.Prefix = p
	}
	i++
	if i < len(f) && f[i] != "to" && isPortList(f[i]) {
		ports, err := parsePorts(f[i])
		if err != nil {
			return e, i, err
		}
		e.Ports = ports
		i++
	}
	return e, i, nil
}

// parsePrefix: "ipno" or "ipno/bits". RFC 6733 §4.3: "The bit width MUST
// be valid for the IP version, and the IP number MUST NOT have bits set
// beyond the mask."
func parsePrefix(a string) (netip.Prefix, error) {
	if !strings.Contains(a, "/") {
		addr, err := netip.ParseAddr(a)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("address %q is not an IP number", a)
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(a)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("address %q: %v", a, err)
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("address %q has bits set beyond the mask", a)
	}
	return p, nil
}

func isPortList(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

func parsePorts(s string) ([]PortRange, error) {
	parts := strings.Split(s, ",")
	if len(parts) > maxPortRanges {
		return nil, fmt.Errorf("more than %d port ranges", maxPortRanges)
	}
	out := make([]PortRange, 0, len(parts))
	for _, p := range parts {
		lo, hi, isRange := strings.Cut(p, "-")
		l, err := strconv.ParseUint(lo, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("port %q", p)
		}
		h := l
		if isRange {
			if h, err = strconv.ParseUint(hi, 10, 16); err != nil || h < l {
				return nil, fmt.Errorf("port range %q", p)
			}
		}
		out = append(out, PortRange{Lo: uint16(l), Hi: uint16(h)})
	}
	return out, nil
}

// String formats r in the RFC 6733 §4.3 syntax; Parse(r.String())
// returns r.
func (r Rule) String() string {
	var b strings.Builder
	if r.Action == Deny {
		b.WriteString("deny ")
	} else {
		b.WriteString("permit ")
	}
	if r.Dir == In {
		b.WriteString("in ")
	} else {
		b.WriteString("out ")
	}
	if r.Proto == 0 {
		b.WriteString("ip")
	} else {
		b.WriteString(strconv.Itoa(int(r.Proto)))
	}
	b.WriteString(" from ")
	writeEndpoint(&b, r.Src)
	b.WriteString(" to ")
	writeEndpoint(&b, r.Dst)
	return b.String()
}

func writeEndpoint(b *strings.Builder, e Endpoint) {
	switch {
	case e.Assigned:
		b.WriteString("assigned")
	case e.Prefix.IsValid():
		if e.Prefix.IsSingleIP() {
			b.WriteString(e.Prefix.Addr().String())
		} else {
			b.WriteString(e.Prefix.String())
		}
	default:
		b.WriteString("any")
	}
	for i, p := range e.Ports {
		if i == 0 {
			b.WriteByte(' ')
		} else {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(p.Lo)))
		if p.Hi != p.Lo {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(int(p.Hi)))
		}
	}
}

// Remote and Local return the remote (network) and local (terminal)
// endpoints of r. RFC 6733 §4.3: "in" is from the terminal, so its src is
// the terminal; "out" is to the terminal, so its dst is.
func (r Rule) Remote() Endpoint {
	if r.Dir == In {
		return r.Dst
	}
	return r.Src
}

func (r Rule) Local() Endpoint {
	if r.Dir == In {
		return r.Src
	}
	return r.Dst
}
