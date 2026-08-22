package ippool_test

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/smf/ippool"
)

func TestPool6_AllocateDistinctPrefixes(t *testing.T) {
	p, err := ippool.New6("2001:db8:45::/62") // 4 usable /64s
	if err != nil {
		t.Fatalf("New6: %v", err)
	}
	seen := map[netip.Prefix]bool{}
	for i := 0; i < 4; i++ {
		pfx, err := p.Allocate()
		if err != nil {
			t.Fatalf("Allocate %d: %v", i, err)
		}
		if pfx.Bits() != 64 {
			t.Fatalf("Allocate %d: bits = %d, want 64", i, pfx.Bits())
		}
		if seen[pfx] {
			t.Fatalf("Allocate %d: duplicate prefix %v", i, pfx)
		}
		seen[pfx] = true
	}
	if _, err := p.Allocate(); err == nil {
		t.Fatal("Allocate on exhausted pool: want error, got nil")
	}
}

func TestPool6_ReleaseReallocates(t *testing.T) {
	p, err := ippool.New6("2001:db8:45::/64")
	if err != nil {
		t.Fatalf("New6: %v", err)
	}
	pfx, err := p.Allocate()
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if want := netip.MustParsePrefix("2001:db8:45::/64"); pfx != want {
		t.Fatalf("Allocate = %v, want %v", pfx, want)
	}
	p.Release(pfx)
	pfx2, err := p.Allocate()
	if err != nil || pfx2 != pfx {
		t.Fatalf("re-Allocate after Release = %v err=%v, want %v", pfx2, err, pfx)
	}
}

func TestNew6_RejectsIPv4(t *testing.T) {
	if _, err := ippool.New6("10.0.0.0/24"); err == nil {
		t.Fatal("New6 with IPv4 CIDR: want error, got nil")
	}
}

func TestNew6_RejectsLongerThan64(t *testing.T) {
	if _, err := ippool.New6("2001:db8:45::/65"); err == nil {
		t.Fatal("New6 with /65 parent: want error, got nil")
	}
}
