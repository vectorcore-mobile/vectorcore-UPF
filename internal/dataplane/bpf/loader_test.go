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

// TestIp6ToBytes (Stage E Phase 13b) locks in that, unlike ipToU32, this
// helper is a direct byte copy with no endianness transform — As16()
// already returns network-byte-order bytes, and cilium/ebpf writes
// [16]uint8 map fields verbatim (see ip6ToBytes's own doc comment for why
// this differs from the scalar __be32 case).
func TestIp6ToBytes(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8:45::2")
	got := ip6ToBytes(ip)
	want := ip.As16()
	if got != want {
		t.Errorf("ip6ToBytes(%s) = %v, want %v", ip, got, want)
	}
}

func TestIp6ToBytesInvalidAddr(t *testing.T) {
	if got := ip6ToBytes(netip.Addr{}); got != ([16]uint8{}) {
		t.Errorf("ip6ToBytes(invalid) = %v, want zero", got)
	}
}

// TestDedupSGiTargets locks in the Phase 4 fix-up's core correctness
// property without needing real interfaces or BPF attach (unavailable in
// this sandbox — see docs/compliance/phase4-xdp-ebpf-dataplane.md): given
// several configured SGi (network-instance, ifname) entries that may
// resolve to overlapping or S5/S8-U-sharing ifindexes, the set of
// interfaces XDP actually attaches to must be exactly the unique ifindexes
// excluding S5/S8-U's — never fewer (a missed attach silently breaks
// downlink for that Network Instance) and never more (a duplicate attach
// on one ifindex fails outright).
func TestDedupSGiTargets(t *testing.T) {
	const s5uIfindex = uint32(2)

	tests := []struct {
		name    string
		targets []sgiTarget
		want    []sgiTarget
	}{
		{
			name:    "single distinct interface",
			targets: []sgiTarget{{name: "eth1", ifindex: 3}},
			want:    []sgiTarget{{name: "eth1", ifindex: 3}},
		},
		{
			name: "two APNs on two distinct VLANs — both must attach",
			targets: []sgiTarget{
				{name: "eth1.100", ifindex: 3},
				{name: "eth1.200", ifindex: 4},
			},
			want: []sgiTarget{
				{name: "eth1.100", ifindex: 3},
				{name: "eth1.200", ifindex: 4},
			},
		},
		{
			name: "two APNs sharing one physical NIC — dedup to one attach",
			targets: []sgiTarget{
				{name: "eth1", ifindex: 3},
				{name: "eth1", ifindex: 3},
			},
			want: []sgiTarget{{name: "eth1", ifindex: 3}},
		},
		{
			name: "an SGi entry that shares the S5/S8-U ifindex is excluded entirely",
			targets: []sgiTarget{
				{name: "eth0", ifindex: s5uIfindex},
				{name: "eth1", ifindex: 3},
			},
			want: []sgiTarget{{name: "eth1", ifindex: 3}},
		},
		{
			name: "every SGi entry shares S5/S8-U — nothing left to attach",
			targets: []sgiTarget{
				{name: "eth0", ifindex: s5uIfindex},
				{name: "eth0:1", ifindex: s5uIfindex},
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dedupSGiTargets(s5uIfindex, tt.targets)
			if len(got) != len(tt.want) {
				t.Fatalf("dedupSGiTargets() = %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("dedupSGiTargets()[%d] = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}
