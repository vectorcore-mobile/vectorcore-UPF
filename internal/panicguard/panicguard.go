// Package panicguard keeps one bad packet or one failing background task
// from taking the whole SMF or UPF down (audit M-9, see
// docs/compliance/m9-m17-m7-m8-stability-fixes.md). Deferred at the start
// of each goroutine that handles untrusted input, Recover turns a panic
// into an error log with the stack, and the goroutine's work item (one
// packet, one frame, one release) is abandoned.
//
// A panic inside a section that unlocks a mutex by hand, not with defer,
// leaves that mutex held; recovering keeps the process up but such a
// lock stays taken. Recovery is still preferred to losing every session.
package panicguard

import (
	"log/slog"
	"runtime/debug"
	"sync/atomic"
)

var recovered atomic.Uint64

// Recover must be called directly by defer. what names the work that
// panicked; attrs are logged with it.
func Recover(log *slog.Logger, what string, attrs ...any) {
	r := recover()
	if r == nil {
		return
	}
	recovered.Add(1)
	if log == nil {
		log = slog.Default()
	}
	log.Error("panic recovered: "+what+" abandoned", append(attrs, "panic", r, "stack", string(debug.Stack()))...)
}

// Go runs fn in a new goroutine under Recover.
func Go(log *slog.Logger, what string, fn func()) {
	go func() {
		defer Recover(log, what)
		fn()
	}()
}

// Count returns how many panics have been recovered (for metrics and
// tests).
func Count() uint64 { return recovered.Load() }
