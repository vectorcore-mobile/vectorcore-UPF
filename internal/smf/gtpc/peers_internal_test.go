package gtpc

import (
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
)

// TestRestartCompare: TS 23.007 Rel-15 §18 "taking the integer roll-over
// into account" on the one-octet Restart counter (TS 29.274 Figure 8.5-1).
func TestRestartCompare(t *testing.T) {
	for _, c := range []struct {
		stored, received uint8
		newer, older     bool
	}{
		{5, 5, false, false},
		{5, 6, true, false},
		{6, 5, false, true},
		{255, 0, true, false}, // roll-over: 0 follows 255
		{0, 255, false, true},
		{10, 137, true, false}, // 127 steps ahead: newer
		{10, 138, false, true}, // 128 steps ahead: treated as older
		{250, 2, true, false},
	} {
		newer, older := restartCompare(c.stored, c.received)
		if newer != c.newer || older != c.older {
			t.Errorf("restartCompare(%d, %d) = newer %v older %v, want %v %v", c.stored, c.received, newer, older, c.newer, c.older)
		}
	}
}

// TestPeerTable_Observe: the §18 store / restart / race rules, and that
// any message from a peer marks its path up again (§20.2.1).
func TestPeerTable_Observe(t *testing.T) {
	tbl := newPeerTable()
	ip := netip.MustParseAddr("10.1.1.1")
	now := time.Now()
	if r, _, _, _, _ := tbl.observe(ip, ie.NewRecovery(7), now); r {
		t.Fatal("first counter reported as a restart; it must only be stored")
	}
	if r, _, _, _, _ := tbl.observe(ip, nil, now); r {
		t.Fatal("message without Recovery reported as a restart")
	}
	if r, _, _, _, raced := tbl.observe(ip, ie.NewRecovery(6), now); r || !raced {
		t.Fatal("older counter: want discarded as a race")
	}
	if r, _, stored, received, _ := tbl.observe(ip, ie.NewRecovery(8), now); !r || stored != 7 || received != 8 {
		t.Fatalf("newer counter: restarted=%v stored=%d received=%d, want true 7 8 (the race value was discarded)", r, stored, received)
	}
	if r, _, _, _, _ := tbl.observe(ip, ie.NewRecovery(8), now); r {
		t.Fatal("same counter again reported as a restart: the new value was not stored")
	}

	if _, first := tbl.markDown(ip, now, now.Add(3*time.Second)); !first {
		t.Fatal("first markDown not reported as the start of a path failure")
	}
	if tbl.heardWithin(ip, time.Hour, now) {
		t.Fatal("peer with a down path counted as heard from")
	}
	if down, first := tbl.markDown(ip, now.Add(4*time.Second), now.Add(5*time.Second)); first || down != 5*time.Second {
		t.Fatalf("second markDown = %v first=%v, want 5s since the first unanswered request was sent", down, first)
	}
	if _, wasDown, _, _, _ := tbl.observe(ip, nil, now.Add(6*time.Second)); !wasDown {
		t.Fatal("message from a down peer did not report the path restored")
	}
	if !tbl.heardWithin(ip, time.Second, now.Add(6*time.Second)) {
		t.Fatal("path not up again after a message from the peer")
	}
}
