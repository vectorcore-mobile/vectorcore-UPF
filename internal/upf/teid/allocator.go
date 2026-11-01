// Package teid provides GTP-U TEID allocation for the UPF's user-plane
// F-TEIDs, allocated when a PDI's F-TEID requests CHOOSE (TS 29.244
// Rel-15 §8.2.3). Deliberately a separate package from
// internal/smf/teid — same allocation pattern, but the SMF and UPF are
// kept as loosely coupled components even though they share a module and
// eventually a process family, per this project's converged-but-composed
// architecture.
package teid

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
)

// Allocator allocates 32-bit TEIDs with collision detection.
type Allocator struct {
	mu   sync.Mutex
	used map[uint32]struct{}
}

// NewAllocator creates a ready-to-use TEID allocator.
func NewAllocator() *Allocator {
	return &Allocator{used: make(map[uint32]struct{})}
}

// Alloc allocates a new unique non-zero TEID.
func (a *Allocator) Alloc() (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for attempts := 0; attempts < 1024; attempts++ {
		t, err := randomU32()
		if err != nil {
			return 0, fmt.Errorf("teid: rand read: %w", err)
		}
		if t == 0 {
			continue
		}
		if _, exists := a.used[t]; !exists {
			a.used[t] = struct{}{}
			return t, nil
		}
	}
	return 0, fmt.Errorf("teid: allocator exhausted after 1024 attempts")
}

// Reserve marks t as allocated without generating it, for recompiling
// previously allocated TEIDs from persisted PFCP state on restart (Stage A
// Phase 6) so a subsequent Alloc cannot hand out a value already in use by
// a restored session. Returns false if t is already reserved (collision)
// or zero.
func (a *Allocator) Reserve(t uint32) bool {
	if t == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.used[t]; exists {
		return false
	}
	a.used[t] = struct{}{}
	return true
}

// InUse reports whether t is currently allocated or reserved.
func (a *Allocator) InUse(t uint32) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.used[t]
	return ok
}

// Free releases a previously allocated TEID back to the pool.
func (a *Allocator) Free(t uint32) {
	if t == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.used, t)
}

func randomU32() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}
