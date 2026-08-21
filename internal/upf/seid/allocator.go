// Package seid allocates 64-bit PFCP Session Endpoint Identifiers (TS
// 29.244 Rel-15 §8.2.37) for sessions this UPF establishes. The SEID
// value itself carries no spec-defined structure — §8.2.37 only says it
// "shall unambiguously identify a session endpoint in the receiving...
// entity" — so any collision-free non-zero generation strategy is
// spec-legal.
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

// Reserve marks s as allocated without generating it, for recompiling
// previously allocated SEIDs from persisted PFCP state on restart (Stage A
// Phase 6). Returns false if s is already reserved (collision) or zero.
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
