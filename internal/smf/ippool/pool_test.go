package ippool_test

import (
	"testing"

	"vectorcore-upf/internal/smf/ippool"
)

func TestAllocate_ReservesNetworkGatewayBroadcast(t *testing.T) {
	p, err := ippool.New("10.0.0.0/30") // 4 addresses: .0 net, .1 gw, .2 usable, .3 bcast
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr, err := p.Allocate()
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if addr.String() != "10.0.0.2" {
		t.Fatalf("Allocate = %s, want 10.0.0.2 (only usable address in a /30)", addr)
	}
}

func TestAllocate_ExhaustionReturnsCauseAllDynamicAddressesOccupied(t *testing.T) {
	// /30 has exactly one usable address; test the exhaustion path
	// deterministically without needing a large pool.
	p, err := ippool.New("10.0.0.0/30")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := p.Allocate(); err != nil {
		t.Fatalf("first Allocate: %v", err)
	}
	if _, err := p.Allocate(); err == nil {
		t.Fatal("expected exhaustion error on second Allocate, got nil")
	}
}

func TestRelease_MakesAddressReallocatable(t *testing.T) {
	p, err := ippool.New("10.0.0.0/30")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	addr, err := p.Allocate()
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	p.Release(addr)
	addr2, err := p.Allocate()
	if err != nil {
		t.Fatalf("Allocate after Release: %v", err)
	}
	if addr2 != addr {
		t.Fatalf("expected released address %s to be reallocated, got %s", addr, addr2)
	}
}

func TestNew_RejectsTooSmallPrefix(t *testing.T) {
	if _, err := ippool.New("10.0.0.0/31"); err == nil {
		t.Fatal("expected error for /31 (no usable addresses), got nil")
	}
	if _, err := ippool.New("10.0.0.0/32"); err == nil {
		t.Fatal("expected error for /32, got nil")
	}
}

func TestNew_RejectsNonIPv4(t *testing.T) {
	if _, err := ippool.New("2001:db8::/64"); err == nil {
		t.Fatal("expected error for IPv6 CIDR, got nil")
	}
}

func TestAllocate_DoesNotAllocateGatewayOrBroadcast(t *testing.T) {
	p, err := ippool.New("192.168.1.0/29") // .0 net, .1 gw, .2-.6 usable, .7 bcast
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	seen := make(map[string]bool)
	for i := 0; i < 5; i++ {
		addr, err := p.Allocate()
		if err != nil {
			t.Fatalf("Allocate %d: %v", i, err)
		}
		if addr.String() == "192.168.1.0" || addr.String() == "192.168.1.1" || addr.String() == "192.168.1.7" {
			t.Fatalf("Allocate returned reserved address %s", addr)
		}
		seen[addr.String()] = true
	}
	if len(seen) != 5 {
		t.Fatalf("got %d distinct addresses, want 5", len(seen))
	}
	if _, err := p.Allocate(); err == nil {
		t.Fatal("expected exhaustion after allocating all 5 usable addresses")
	}
}
