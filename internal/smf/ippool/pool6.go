// Package ippool (this file, Stage E Phase 13): allocates UE IPv6 /64
// prefixes from a per-APN parent prefix. TS 29.274 Rel-15 §8.14's own
// NOTE on the PAA IE ("The Prefix Length within PAA IE has a fixed value
// of /64") is why this pool only ever hands out /64s — see
// internal/gtpv2/ie.NewPAAIPv6's doc comment for the same citation. Not
// itself a 3GPP wire concern, same framing as Pool (IPv4).
package ippool

import (
	"fmt"
	"net/netip"
	"sync"
)

// ue64PrefixBits is the fixed UE prefix length this pool allocates.
const ue64PrefixBits = 64

// Pool6 allocates /64 prefixes from a parent IPv6 prefix (e.g. a
// configured /48 or /56 per APN). Unlike Pool (IPv4), there is no
// network/gateway/broadcast reservation concept for a /64 boundary —
// every /64 within the parent is allocatable.
type Pool6 struct {
	mu        sync.Mutex
	parent    netip.Prefix
	total     uint64 // number of /64s in parent
	cursor    uint64
	allocated map[netip.Prefix]struct{}
}

// New6 creates a Pool6 over parentCIDR (e.g. "2001:db8:45::/48"). Returns
// an error if parentCIDR is not an IPv6 prefix of at least /64 (a /64
// parent yields exactly one allocatable prefix; anything longer than /64
// cannot contain a whole /64).
func New6(parentCIDR string) (*Pool6, error) {
	prefix, err := netip.ParsePrefix(parentCIDR)
	if err != nil {
		return nil, fmt.Errorf("ippool: invalid IPv6 CIDR %q: %w", parentCIDR, err)
	}
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return nil, fmt.Errorf("ippool: %q is not an IPv6 prefix", parentCIDR)
	}
	prefix = prefix.Masked()
	if prefix.Bits() > ue64PrefixBits {
		return nil, fmt.Errorf("ippool: %q is longer than /64 — cannot contain a whole UE /64 prefix", parentCIDR)
	}
	total := uint64(1) << (ue64PrefixBits - prefix.Bits())
	return &Pool6{parent: prefix, total: total, allocated: make(map[netip.Prefix]struct{})}, nil
}

func (p *Pool6) prefixAt(offset uint64) netip.Prefix {
	base := p.parent.Addr().As16()
	// The /64 index occupies the high 64 bits beyond the parent's own
	// prefix bits, i.e. bits [parent.Bits(), 64). Add offset there.
	var idx [8]byte
	for i := 0; i < 8; i++ {
		idx[7-i] = byte(offset >> (8 * i))
	}
	// OR the offset bits into the address at the byte boundary of octet 8
	// (the /64 boundary) — parent.Bits() is always <= 64 here (checked in
	// New6), and this project only supports byte-aligned parent prefixes
	// in practice (any /48 or /56 is byte-aligned); a non-byte-aligned
	// parent bit count is out of scope this phase.
	for i := 0; i < 8; i++ {
		base[8+i] |= idx[i]
	}
	addr := netip.AddrFrom16(base)
	return netip.PrefixFrom(addr, ue64PrefixBits)
}

// Allocate returns the next free /64 prefix, or an error if exhausted.
func (p *Pool6) Allocate() (netip.Prefix, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := uint64(0); i < p.total; i++ {
		offset := (p.cursor + i) % p.total
		candidate := p.prefixAt(offset)
		if _, taken := p.allocated[candidate]; !taken {
			p.allocated[candidate] = struct{}{}
			p.cursor = (offset + 1) % p.total
			return candidate, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("ippool: IPv6 pool exhausted")
}

// Release returns a prefix to the pool.
func (p *Pool6) Release(prefix netip.Prefix) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.allocated, prefix)
}

// Len returns the number of currently allocated prefixes.
func (p *Pool6) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.allocated)
}
