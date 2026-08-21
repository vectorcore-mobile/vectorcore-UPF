package teid_test

import (
	"testing"

	"vectorcore-upf/internal/smf/teid"
)

func TestReserve_MarksValueUsed(t *testing.T) {
	a := teid.NewAllocator()
	if !a.Reserve(42) {
		t.Fatal("Reserve(42) = false on empty allocator, want true")
	}
	if a.Len() != 1 {
		t.Fatalf("Len = %d, want 1", a.Len())
	}
}

func TestReserve_CollisionReturnsFalse(t *testing.T) {
	a := teid.NewAllocator()
	if !a.Reserve(42) {
		t.Fatal("first Reserve(42) = false, want true")
	}
	if a.Reserve(42) {
		t.Fatal("second Reserve(42) = true, want false (collision)")
	}
	if a.Len() != 1 {
		t.Fatalf("Len = %d, want 1 (no double-count on collision)", a.Len())
	}
}

func TestReserve_ZeroRejected(t *testing.T) {
	a := teid.NewAllocator()
	if a.Reserve(0) {
		t.Fatal("Reserve(0) = true, want false")
	}
}

func TestReserve_PreventsSubsequentAllocCollision(t *testing.T) {
	// Restore-time use case: a persisted TEID must not be reissued by a
	// later live Alloc call.
	a := teid.NewAllocator()
	a.Reserve(7)
	for i := 0; i < 1000; i++ {
		got, err := a.Alloc()
		if err != nil {
			t.Fatalf("Alloc: %v", err)
		}
		if got == 7 {
			t.Fatal("Alloc returned a reserved TEID")
		}
		a.Free(got)
	}
}
