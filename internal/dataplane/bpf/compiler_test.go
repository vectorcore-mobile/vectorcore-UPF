package bpf

import (
	"net/netip"
	"testing"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/upf/pfcpserver"
)

func testSession() *pfcpserver.Session {
	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwIP := netip.MustParseAddr("192.0.2.10")
	return &pfcpserver.Session{
		UPSEID: 0x1122334455667788,
		PDRs: map[uint16]*pfcpserver.PDR{
			1: {ID: 1, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: 0xDEADBEEF, FARID: 1},
			2: {ID: 2, SourceInterface: pfcpie.InterfaceCore, UEIP: ueIP, FARID: 2},
		},
		FARs: map[uint32]*pfcpserver.FAR{
			1: {ID: 1, ApplyAction: pfcpie.ApplyActionFORW},
			2: {ID: 2, ApplyAction: pfcpie.ApplyActionFORW, HasOHC: true, OHCDesc: pfcpie.OHCDescGTPUUDPIPv4, OHCTEID: 0xCAFEBABE, OHCIPv4: sgwIP},
		},
	}
}

func TestPlanSession_UplinkForward(t *testing.T) {
	sess := testSession()
	local := netip.MustParseAddr("192.0.2.1")
	plan := planSession(sess, local)

	if len(plan.ul) != 1 {
		t.Fatalf("ul ops: got %d, want 1", len(plan.ul))
	}
	op := plan.ul[0]
	if op.teid != 0xDEADBEEF {
		t.Errorf("teid: got %#x, want %#x", op.teid, 0xDEADBEEF)
	}
	if op.action != ActionForward {
		t.Errorf("action: got %d, want ActionForward", op.action)
	}
	wantUEIP := netip.MustParseAddr("10.45.0.2")
	if op.ueIP != wantUEIP {
		t.Errorf("ueIP (anti-spoof value, from the sibling downlink PDR): got %s, want %s", op.ueIP, wantUEIP)
	}
}

func TestPlanSession_DownlinkForwardWithOHC(t *testing.T) {
	sess := testSession()
	local := netip.MustParseAddr("192.0.2.1")
	plan := planSession(sess, local)

	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	op := plan.dl[0]
	if op.action != ActionForward {
		t.Errorf("action: got %d, want ActionForward", op.action)
	}
	if op.sgwTEID != 0xCAFEBABE {
		t.Errorf("sgwTEID: got %#x, want %#x", op.sgwTEID, 0xCAFEBABE)
	}
	wantSGWIP := netip.MustParseAddr("192.0.2.10")
	if op.sgwIP != wantSGWIP {
		t.Errorf("sgwIP: got %s, want %s", op.sgwIP, wantSGWIP)
	}
	if op.localIP != local {
		t.Errorf("localIP: got %s, want %s", op.localIP, local)
	}
}

// TestPlanSession_DownlinkDropNoOHC covers the documented Phase 3 gap
// (docs/compliance/phase3-pfcp-layer.md): a downlink FAR with Apply
// Action=FORW but no Outer Header Creation (the SGW-U F-TEID was unknown
// at session establishment) must fail safe to DROP, never emit a GTP-U
// packet with a zero TEID/IP.
func TestPlanSession_DownlinkDropNoOHC(t *testing.T) {
	sess := testSession()
	sess.FARs[2] = &pfcpserver.FAR{ID: 2, ApplyAction: pfcpie.ApplyActionFORW} // FORW, no OHC
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	if plan.dl[0].action != ActionDrop {
		t.Errorf("action: got %d, want ActionDrop (fail-safe on FORW with no OHC)", plan.dl[0].action)
	}
}

func TestPlanSession_ExplicitDropAction(t *testing.T) {
	sess := testSession()
	sess.FARs[1] = &pfcpserver.FAR{ID: 1, ApplyAction: pfcpie.ApplyActionDROP}
	sess.FARs[2] = &pfcpserver.FAR{ID: 2, ApplyAction: pfcpie.ApplyActionDROP}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if plan.ul[0].action != ActionDrop {
		t.Errorf("uplink action: got %d, want ActionDrop", plan.ul[0].action)
	}
	if plan.dl[0].action != ActionDrop {
		t.Errorf("downlink action: got %d, want ActionDrop", plan.dl[0].action)
	}
}

func TestPlanSession_MissingFAR_FailsSafeToDrop(t *testing.T) {
	sess := testSession()
	delete(sess.FARs, 1) // PDR 1 references a FAR ID that doesn't exist
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if plan.ul[0].action != ActionDrop {
		t.Errorf("action with missing FAR: got %d, want ActionDrop", plan.ul[0].action)
	}
}

func TestPlanSession_Remove(t *testing.T) {
	sess := testSession()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	plan.remove = true
	if !plan.remove {
		t.Fatal("remove flag not set")
	}
	// Removal reuses the same install-time ops (teid/ueIP keys); apply()
	// branches on plan.remove to call Remove* instead of Install*/Init*.
	if len(plan.ul) != 1 || len(plan.dl) != 1 {
		t.Fatalf("remove plan ops: ul=%d dl=%d, want 1/1", len(plan.ul), len(plan.dl))
	}
}

// TestRuleCounterID_DeterministicAndDistinct locks in the property the
// compiler depends on: the same (SEID, PDR ID) always yields the same
// counter ID (so RemoveSession can find what InstallSession created), and
// different PDRs don't collide.
func TestRuleCounterID_DeterministicAndDistinct(t *testing.T) {
	a1 := ruleCounterID(0x1122334455667788, 1)
	a1again := ruleCounterID(0x1122334455667788, 1)
	if a1 != a1again {
		t.Errorf("not deterministic: %d != %d", a1, a1again)
	}
	a2 := ruleCounterID(0x1122334455667788, 2)
	if a1 == a2 {
		t.Errorf("PDR 1 and PDR 2 within the same session collided: both %d", a1)
	}
	b1 := ruleCounterID(0x99AABBCCDDEEFF00, 1)
	if a1 == b1 {
		t.Errorf("PDR 1 in two different sessions collided: both %d", a1)
	}
}

func TestActionFromApply(t *testing.T) {
	if got := actionFromApply(pfcpie.ApplyActionFORW); got != ActionForward {
		t.Errorf("FORW: got %d, want ActionForward", got)
	}
	if got := actionFromApply(pfcpie.ApplyActionDROP); got != ActionDrop {
		t.Errorf("DROP: got %d, want ActionDrop", got)
	}
	if got := actionFromApply(0); got != ActionDrop {
		t.Errorf("unset (0): got %d, want ActionDrop (fail safe)", got)
	}
}

func TestPlanSession_UnmatchedPDRSkipped(t *testing.T) {
	sess := &pfcpserver.Session{
		UPSEID: 1,
		PDRs: map[uint16]*pfcpserver.PDR{
			// Access interface but no LocalTEID, and Core interface but no
			// UE IP: matches neither known shape.
			9: {ID: 9, SourceInterface: pfcpie.InterfaceAccess},
		},
		FARs: map[uint32]*pfcpserver.FAR{},
	}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if len(plan.ul) != 0 || len(plan.dl) != 0 {
		t.Fatalf("expected no ops for unmatched PDR, got ul=%d dl=%d", len(plan.ul), len(plan.dl))
	}
	if len(plan.skipped) != 1 || plan.skipped[0] != 9 {
		t.Errorf("skipped: got %v, want [9]", plan.skipped)
	}
}

func TestPlanSession_NilSession(t *testing.T) {
	plan := planSession(nil, netip.MustParseAddr("192.0.2.1"))
	if len(plan.ul) != 0 || len(plan.dl) != 0 {
		t.Fatalf("nil session should produce an empty plan, got ul=%d dl=%d", len(plan.ul), len(plan.dl))
	}
}
