// Package seid allocates 64-bit PFCP Session Endpoint Identifiers (TS
// 29.244 Rel-15 §8.2.37) for sessions this SMF establishes toward the
// UPF. Mirrors internal/upf/seid's allocation strategy; kept as a
// separate package for the same reason internal/upf/teid is kept
// separate from internal/smf/teid — SMF and UPF stay loosely coupled
// components even though they share a module.
package seid

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
)

// Allocator allocates 64-bit SEIDs with collision detection.
type Allocator struct {
	mu   sync.Mutex
	used map[uint64]struct{}
}

// NewAllocator creates a ready-to-use SEID allocator.
func NewAllocator() *Allocator {
	return &Allocator{used: make(map[uint64]struct{})}
}

// Alloc allocates a new unique non-zero SEID.
func (a *Allocator) Alloc() (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for attempts := 0; attempts < 1024; attempts++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("seid: rand read: %w", err)
		}
		s := binary.BigEndian.Uint64(b[:])
		if s == 0 {
			continue
		}
		if _, exists := a.used[s]; !exists {
			a.used[s] = struct{}{}
			return s, nil
		}
	}
	return 0, fmt.Errorf("seid: allocator exhausted after 1024 attempts")
}

// Reserve marks s as allocated without generating it, for restoring
// previously allocated SEIDs from persisted state (Stage A Phase 6).
// Returns false if s is already reserved (collision) or zero.
func (a *Allocator) Reserve(s uint64) bool {
	if s == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.used[s]; exists {
		return false
	}
	a.used[s] = struct{}{}
	return true
}

// Free releases a previously allocated SEID back to the pool.
func (a *Allocator) Free(s uint64) {
	if s == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.used, s)
}

// Len returns how many SEIDs are allocated (audit M-8: lets tests and OAM
// see a leak).
func (a *Allocator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.used)
}
