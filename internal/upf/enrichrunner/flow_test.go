package enrichrunner

import (
	"net/netip"
	"testing"
)

func TestFlowTable_SetAndLookup(t *testing.T) {
	ft := newFlowTable()
	k := FlowKey{Src: netip.MustParseAddr("198.51.100.10"), SrcPort: 51000, Dst: netip.MustParseAddr("203.0.113.5"), DstPort: 80}
	ft.set(k, 37)
	if got := ft.uplinkDelta(k); got != 37 {
		t.Fatalf("uplinkDelta = %d, want 37", got)
	}
}

func TestFlowTable_DownlinkDeltaUsesReverseKey(t *testing.T) {
	ft := newFlowTable()
	up := FlowKey{Src: netip.MustParseAddr("198.51.100.10"), SrcPort: 51000, Dst: netip.MustParseAddr("203.0.113.5"), DstPort: 80}
	down := up.reverse()
	ft.set(up, 37)
	if got := ft.downlinkDelta(down); got != 37 {
		t.Fatalf("downlinkDelta(reverse of set key) = %d, want 37", got)
	}
}

func TestFlowTable_EvictClearsBothDirections(t *testing.T) {
	ft := newFlowTable()
	up := FlowKey{Src: netip.MustParseAddr("198.51.100.10"), SrcPort: 51000, Dst: netip.MustParseAddr("203.0.113.5"), DstPort: 80}
	ft.set(up, 37)
	ft.evict(up)
	if got := ft.uplinkDelta(up); got != 0 {
		t.Fatalf("uplinkDelta after evict = %d, want 0", got)
	}
	if got := ft.downlinkDelta(up.reverse()); got != 0 {
		t.Fatalf("downlinkDelta after evict = %d, want 0", got)
	}
}

func TestFlowTable_UnknownFlowReturnsZero(t *testing.T) {
	ft := newFlowTable()
	k := FlowKey{Src: netip.MustParseAddr("198.51.100.10"), SrcPort: 1, Dst: netip.MustParseAddr("203.0.113.5"), DstPort: 80}
	if got := ft.uplinkDelta(k); got != 0 {
		t.Fatalf("uplinkDelta on unset flow = %d, want 0", got)
	}
}
