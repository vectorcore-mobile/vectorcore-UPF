package bpf

import (
	"net/netip"
	"testing"
)

// TestByteOrderHelpers locks in ipToU32/hostU32ToBE's byte layout: the
// stored Go uint32 must produce, once cilium/ebpf copies it into the map in
// host (little-endian, on this project's build targets) byte order, the
// same raw bytes the C program's __be32 fields compare/write on the wire.
// This is exactly the class of bug that compiles and runs fine while
// silently sending the wrong bytes — see loader.go's doc comment.
func TestByteOrderHelpers(t *testing.T) {
	ip := netip.MustParseAddr("10.45.0.2")
	got := ipToU32(ip)
	// Expect memory bytes [10,45,0,2] (address order) when this uint32 is
	// written in little-endian order — i.e. LSB=10, byte1=45, byte2=0, MSB=2.
	want := uint32(10) | uint32(45)<<8 | uint32(0)<<16 | uint32(2)<<24
	if got != want {
		t.Errorf("ipToU32(%s) = %#08x, want %#08x", ip, got, want)
	}

	teid := uint32(0x12345678)
	gotTEID := hostU32ToBE(teid)
	// Expect memory bytes [0x12,0x34,0x56,0x78] (address order, i.e. the
	// wire representation) when written little-endian — LSB=0x12, MSB=0x78.
	wantTEID := uint32(0x12) | uint32(0x34)<<8 | uint32(0x56)<<16 | uint32(0x78)<<24
	if gotTEID != wantTEID {
		t.Errorf("hostU32ToBE(%#08x) = %#08x, want %#08x", teid, gotTEID, wantTEID)
	}
}

func TestIpToU32InvalidAddr(t *testing.T) {
	if got := ipToU32(netip.Addr{}); got != 0 {
		t.Errorf("ipToU32(invalid) = %#08x, want 0", got)
	}
}
