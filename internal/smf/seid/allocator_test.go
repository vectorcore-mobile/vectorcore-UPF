package seid_test

import (
	"testing"

	"vectorcore-upf/internal/smf/seid"
)

func TestReserve_MarksValueUsed(t *testing.T) {
	a := seid.NewAllocator()
	if !a.Reserve(0xC0FFEE) {
		t.Fatal("Reserve = false on empty allocator, want true")
	}
	if a.Reserve(0xC0FFEE) {
		t.Fatal("Reserve succeeded twice, want the value to now be in use")
	}
}

func TestReserve_ZeroRejected(t *testing.T) {
	a := seid.NewAllocator()
	if a.Reserve(0) {
		t.Fatal("Reserve(0) = true, want false")
	}
}

func TestReserve_PreventsSubsequentAllocCollision(t *testing.T) {
	a := seid.NewAllocator()
	a.Reserve(0xC0FFEE)
	for i := 0; i < 1000; i++ {
		got, err := a.Alloc()
		if err != nil {
			t.Fatalf("Alloc: %v", err)
		}
		if got == 0xC0FFEE {
			t.Fatal("Alloc returned a reserved SEID")
		}
		a.Free(got)
	}
}
