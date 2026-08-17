// Package recovery manages the SMF's GTPv2-C restart counter per TS
// 29.274 Rel-15 §7.1.1/§7.1.2, sent in the Recovery IE (§8.5). The value
// is persisted to stable storage so peers can detect node restarts,
// structurally matching vectorcore-sgw's internal/sgwc/recovery (already
// audited against the same spec requirement) — see
// docs/compliance/phase1-gtpv2c-wire-layer.md's "Restart counter
// persistence" note for why this is not a numeric constant needing its
// own spec extraction: the behavior comes directly from §7.1.1/§7.1.2's
// text, not from a value asserted from memory.
package recovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

// Counter holds the GTPv2-C restart counter for this SMF instance. Wraps
// at 255 per the Recovery IE's 1-octet encoding (TS 29.274 Rel-15 Figure
// 8.5-1).
type Counter struct {
	val atomic.Uint32
}

// New creates a Counter initialised to initial+1. Every process start is
// a restart per TS 29.274 Rel-15 §7.1.1 ("The Recovery information
// element contains the local Restart Counter"); the value must increase
// each time so peers can detect loss of local context. Prefer LoadOrInit
// to persist the value across restarts.
func New(initial uint8) *Counter {
	c := &Counter{}
	c.val.Store(uint32((initial + 1) & 0xFF))
	return c
}

// LoadOrInit loads the persisted restart counter from path, increments
// it, writes the new value back, and returns a ready Counter. If path
// does not exist (first boot), the counter starts from 0 -> 1.
func LoadOrInit(path string) (*Counter, error) {
	var prev uint8
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read recovery counter %q: %w", path, err)
	}
	if err == nil && len(data) >= 1 {
		prev = data[0]
	}

	c := New(prev)

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create state dir for recovery counter: %w", err)
	}
	if err := os.WriteFile(path, []byte{c.Value()}, 0o644); err != nil {
		return nil, fmt.Errorf("write recovery counter %q: %w", path, err)
	}
	return c, nil
}

// Value returns the current restart counter value.
func (c *Counter) Value() uint8 {
	return uint8(c.val.Load() & 0xFF)
}
