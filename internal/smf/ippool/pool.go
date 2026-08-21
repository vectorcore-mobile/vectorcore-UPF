// Package ippool allocates UE IPv4 addresses from a per-APN CIDR pool.
// Not itself a 3GPP wire concern — this is local resource management
// behind the PAA IE (TS 29.274 Rel-15 §8.14), which only carries the
// resulting address.
package ippool

import (
	"fmt"
	"net/netip"
	"sync"
)

// Pool allocates IPv4 addresses from a CIDR range. The network address,
// broadcast address, and the first usable address (reserved as the
// gateway address for routed SGi, per the Phase 1 handoff's "straightforward
// routed SGi networking" requirement) are never allocated to a UE.
type Pool struct {
	mu        sync.Mutex
	firstUE   uint32 // network + 2, as a uint32 host-order address
	usable    uint32 // count of UE-allocatable addresses
	cursor    uint32 // offset from firstUE to try next
	allocated map[netip.Addr]struct{}
}

// New creates a pool over cidr (e.g. "10.45.0.0/16"). Returns an error if
// the prefix has fewer than 1 usable address after reserving the network,
// gateway (network+1), and broadcast addresses.
func New(cidr string) (*Pool, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("ippool: invalid CIDR %q: %w", cidr, err)
	}
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("ippool: %q is not an IPv4 prefix", cidr)
	}
	prefix = prefix.Masked()
	if prefix.Bits() > 30 {
		return nil, fmt.Errorf("ippool: %q is too small (need at least a /30)", cidr)
	}
	total := uint32(1) << (32 - prefix.Bits())
	// Reserve network (1), gateway (1), broadcast (1).
	if total < 4 {
		return nil, fmt.Errorf("ippool: %q has no usable addresses after reserving network/gateway/broadcast", cidr)
	}
	netAddr := addrToUint32(prefix.Addr())
	return &Pool{
		firstUE:   netAddr + 2,
		usable:    total - 3,
		allocated: make(map[netip.Addr]struct{}),
	}, nil
}

func addrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func uint32ToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Allocate returns the next free address in the pool, or an error if
// exhausted. Callers should map that error to TS 29.274 Rel-15 Cause
// "All dynamic addresses are occupied" (84).
func (p *Pool) Allocate() (netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for i := uint32(0); i < p.usable; i++ {
		offset := (p.cursor + i) % p.usable
		candidate := uint32ToAddr(p.firstUE + offset)
		if _, taken := p.allocated[candidate]; !taken {
			p.allocated[candidate] = struct{}{}
			p.cursor = (offset + 1) % p.usable
			return candidate, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("ippool: exhausted")
}

// Reserve marks addr as allocated without drawing it from the cursor scan,
// for restoring a UE address from persisted session state (Stage A Phase
// 6). Returns false if addr is already allocated (collision) or outside
// this pool's usable range — the caller should treat the restored record
// as unusable in either case.
func (p *Pool) Reserve(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := addrToUint32(addr)
	if v < p.firstUE || v >= p.firstUE+p.usable {
		return false
	}
	if _, taken := p.allocated[addr]; taken {
		return false
	}
	p.allocated[addr] = struct{}{}
	return true
}

// Release returns an address to the pool.
func (p *Pool) Release(addr netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.allocated, addr)
}

// Len returns the number of currently allocated addresses.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.allocated)
}
