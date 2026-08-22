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

// testDualStackSession (Stage E Phase 13b) is testSession's dual-stack
// analogue: the downlink PDR carries both UEIP and UEIPv6 on the same
// PDR, matching how internal/upf/pfcpserver parses a dual-stack UE IP
// Address IE (TS 29.244 §8.2.62) — see that struct's own doc comment.
func testDualStackSession() *pfcpserver.Session {
	sess := testSession()
	sess.PDRs[2].UEIPv6 = netip.MustParseAddr("2001:db8:45::2")
	return sess
}

// testPureV6Session is a session with no IPv4 UE address at all — the
// PDN Type IPv6 case (as opposed to IPv4v6 dual-stack).
func testPureV6Session() *pfcpserver.Session {
	sess := testSession()
	sess.PDRs[2].UEIP = netip.Addr{}
	sess.PDRs[2].UEIPv6 = netip.MustParseAddr("2001:db8:45::2")
	return sess
}

// TestPlanSession_DualStackUplinkCarriesBothAddresses (Stage E Phase 13b)
// proves the anti-spoof value for a dual-stack bearer's single uplink
// TEID carries both possible inner-packet addresses — see
// ulOp.ueIP/ueIPv6's doc comment for why one TEID needs both.
func TestPlanSession_DualStackUplinkCarriesBothAddresses(t *testing.T) {
	sess := testDualStackSession()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.ul) != 1 {
		t.Fatalf("ul ops: got %d, want 1", len(plan.ul))
	}
	op := plan.ul[0]
	wantV4 := netip.MustParseAddr("10.45.0.2")
	wantV6 := netip.MustParseAddr("2001:db8:45::2")
	if op.ueIP != wantV4 {
		t.Errorf("ueIP: got %s, want %s", op.ueIP, wantV4)
	}
	if op.ueIPv6 != wantV6 {
		t.Errorf("ueIPv6: got %s, want %s", op.ueIPv6, wantV6)
	}
}

// TestPlanSession_DualStackDownlinkCompilesTwoOps proves one dual-stack
// PDR compiles to two independent dlOps (one v4, one v6 — see dlOp.isV6's
// doc comment), sharing the same FAR-derived fields and counter.
func TestPlanSession_DualStackDownlinkCompilesTwoOps(t *testing.T) {
	sess := testDualStackSession()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.dl) != 2 {
		t.Fatalf("dl ops: got %d, want 2", len(plan.dl))
	}
	var v4, v6 *dlOp
	for i := range plan.dl {
		if plan.dl[i].isV6 {
			v6 = &plan.dl[i]
		} else {
			v4 = &plan.dl[i]
		}
	}
	if v4 == nil || v6 == nil {
		t.Fatalf("expected one v4 and one v6 dlOp, got %+v", plan.dl)
	}
	wantV4 := netip.MustParseAddr("10.45.0.2")
	wantV6 := netip.MustParseAddr("2001:db8:45::2")
	if v4.ueIP != wantV4 {
		t.Errorf("v4 dlOp.ueIP: got %s, want %s", v4.ueIP, wantV4)
	}
	if v6.ueIP != wantV6 {
		t.Errorf("v6 dlOp.ueIP: got %s, want %s", v6.ueIP, wantV6)
	}
	if v4.counterID != v6.counterID {
		t.Errorf("v4/v6 dlOps for the same PDR should share one counter: got %d and %d", v4.counterID, v6.counterID)
	}
	if v4.sgwTEID != 0xCAFEBABE || v6.sgwTEID != 0xCAFEBABE {
		t.Errorf("both dlOps should carry the shared FAR's sgwTEID: v4=%#x v6=%#x", v4.sgwTEID, v6.sgwTEID)
	}
}

// TestPlanSession_PureIPv6DownlinkNotSkipped (Stage E Phase 13b) is a
// regression test for a real bug found while implementing this phase:
// the downlink case condition originally required pdr.UEIP.IsValid()
// alone, so a pure-IPv6 PDR (UEIP invalid, only UEIPv6 valid) fell
// through to the default/skipped branch instead of compiling to a
// downlink op at all.
func TestPlanSession_PureIPv6DownlinkNotSkipped(t *testing.T) {
	sess := testPureV6Session()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.skipped) != 0 {
		t.Fatalf("skipped PDRs: got %v, want none (pure-IPv6 PDR must not be skipped)", plan.skipped)
	}
	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	if !plan.dl[0].isV6 {
		t.Errorf("dl op isV6: got false, want true")
	}
	wantV6 := netip.MustParseAddr("2001:db8:45::2")
	if plan.dl[0].ueIP != wantV6 {
		t.Errorf("dl op ueIP: got %s, want %s", plan.dl[0].ueIP, wantV6)
	}
}

// TestPlanSession_PureIPv6UplinkHasNoIPv4AntiSpoof proves a pure-IPv6
// session's uplink anti-spoof value carries no IPv4 address at all (the
// zero/invalid netip.Addr) — InstallULRule's HasIp4 gate (loader.go) is
// what turns this into "reject any IPv4 inner packet on this TEID" in
// the BPF program (ebpf/xdp_upf_gtpu.c's has_ip4 check).
func TestPlanSession_PureIPv6UplinkHasNoIPv4AntiSpoof(t *testing.T) {
	sess := testPureV6Session()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.ul) != 1 {
		t.Fatalf("ul ops: got %d, want 1", len(plan.ul))
	}
	if plan.ul[0].ueIP.IsValid() {
		t.Errorf("ul op ueIP: got %s, want invalid (no IPv4 bound to this pure-IPv6 session)", plan.ul[0].ueIP)
	}
	wantV6 := netip.MustParseAddr("2001:db8:45::2")
	if plan.ul[0].ueIPv6 != wantV6 {
		t.Errorf("ul op ueIPv6: got %s, want %s", plan.ul[0].ueIPv6, wantV6)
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

// TestPlanSession_UplinkEnrichWhenFARHasHeaderEnrichment (Stage F Phase
// 14) proves an uplink FAR carrying Header Enrichment content compiles to
// ActionEnrich instead of ActionForward.
func TestPlanSession_UplinkEnrichWhenFARHasHeaderEnrichment(t *testing.T) {
	sess := testSession()
	sess.FARs[1].HasHeaderEnrichment = true
	sess.FARs[1].HeaderEnrichment = pfcpie.HeaderEnrichment{HeaderType: pfcpie.HeaderTypeHTTP, Name: "X-MSISDN", Value: "15551234567"}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.ul) != 1 {
		t.Fatalf("ul ops: got %d, want 1", len(plan.ul))
	}
	if plan.ul[0].action != ActionEnrich {
		t.Errorf("action: got %d, want ActionEnrich(%d)", plan.ul[0].action, ActionEnrich)
	}
}

// TestPlanSession_HeaderEnrichmentNeverOverridesDrop proves rule C21 (PFCP
// Apply Action is authoritative): a DROP FAR with Header Enrichment
// content (should never happen from this project's own SMF, but a
// defensive fail-safe against a malformed/unexpected PFCP peer) must stay
// ActionDrop, never get "upgraded" to ActionEnrich.
func TestPlanSession_HeaderEnrichmentNeverOverridesDrop(t *testing.T) {
	sess := testSession()
	sess.FARs[1].ApplyAction = pfcpie.ApplyActionDROP
	sess.FARs[1].HasHeaderEnrichment = true
	sess.FARs[1].HeaderEnrichment = pfcpie.HeaderEnrichment{HeaderType: pfcpie.HeaderTypeHTTP, Name: "X-MSISDN", Value: "15551234567"}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.ul) != 1 {
		t.Fatalf("ul ops: got %d, want 1", len(plan.ul))
	}
	if plan.ul[0].action != ActionDrop {
		t.Errorf("action: got %d, want ActionDrop(%d) — Header Enrichment must never override an explicit DROP", plan.ul[0].action, ActionDrop)
	}
}

// TestPlanSession_DownlinkEnrichWhenSessionHasHeaderEnrichment (Stage F
// Phase 14c) proves the closed gap: a session whose uplink FAR carries
// Header Enrichment content also compiles its IPv4 downlink rule to
// ActionEnrich, so the origin's responses/ACKs on the same connection get
// diverted to the same proxy — see sessionHasHeaderEnrichment's own doc
// comment for why this is a derived, not independently invented, signal.
func TestPlanSession_DownlinkEnrichWhenSessionHasHeaderEnrichment(t *testing.T) {
	sess := testSession()
	sess.FARs[1].HasHeaderEnrichment = true
	sess.FARs[1].HeaderEnrichment = pfcpie.HeaderEnrichment{HeaderType: pfcpie.HeaderTypeHTTP, Name: "X-MSISDN", Value: "15551234567"}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	if plan.dl[0].action != ActionEnrich {
		t.Errorf("dl action: got %d, want ActionEnrich(%d)", plan.dl[0].action, ActionEnrich)
	}
}

// TestPlanSession_DownlinkHeaderEnrichmentNeverOverridesDrop mirrors
// TestPlanSession_HeaderEnrichmentNeverOverridesDrop for the downlink
// side: the downlink FAR's own explicit DROP is never "upgraded" to
// ActionEnrich just because the session is enrichment-enabled.
func TestPlanSession_DownlinkHeaderEnrichmentNeverOverridesDrop(t *testing.T) {
	sess := testSession()
	sess.FARs[1].HasHeaderEnrichment = true
	sess.FARs[1].HeaderEnrichment = pfcpie.HeaderEnrichment{HeaderType: pfcpie.HeaderTypeHTTP, Name: "X-MSISDN", Value: "15551234567"}
	sess.FARs[2].ApplyAction = pfcpie.ApplyActionDROP
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	if plan.dl[0].action != ActionDrop {
		t.Errorf("dl action: got %d, want ActionDrop(%d) — Header Enrichment must never override an explicit DROP", plan.dl[0].action, ActionDrop)
	}
}

// TestPlanSession_DownlinkIPv6NeverGetsActionEnrich proves the explicit
// v4-only scope of this phase's downlink enrichment redirect: a
// dual-stack session's IPv6 dlOp always stays ActionForward, even when
// the same session's IPv4 dlOp correctly compiles to ActionEnrich —
// ebpf/xdp_upf_gtpu.c's downlink enrichment redirect only exists in the
// IPv4 inner-packet branch this phase.
func TestPlanSession_DownlinkIPv6NeverGetsActionEnrich(t *testing.T) {
	sess := testDualStackSession()
	sess.FARs[1].HasHeaderEnrichment = true
	sess.FARs[1].HeaderEnrichment = pfcpie.HeaderEnrichment{HeaderType: pfcpie.HeaderTypeHTTP, Name: "X-MSISDN", Value: "15551234567"}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	if len(plan.dl) != 2 {
		t.Fatalf("dl ops: got %d, want 2", len(plan.dl))
	}
	var v4, v6 *dlOp
	for i := range plan.dl {
		if plan.dl[i].isV6 {
			v6 = &plan.dl[i]
		} else {
			v4 = &plan.dl[i]
		}
	}
	if v4 == nil || v6 == nil {
		t.Fatalf("expected one v4 and one v6 dlOp, got %+v", plan.dl)
	}
	if v4.action != ActionEnrich {
		t.Errorf("v4 dl action: got %d, want ActionEnrich(%d)", v4.action, ActionEnrich)
	}
	if v6.action != ActionForward {
		t.Errorf("v6 dl action: got %d, want ActionForward(%d) — IPv6 downlink enrichment redirect is out of scope this phase", v6.action, ActionForward)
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

// testSessionWithQER (Stage B Phase 7) extends testSession with a QER
// referenced by both PDRs and a Transport Level Marking IE on the
// downlink FAR, exercising Gate/MBR/DSCP compilation.
func testSessionWithQER(gate pfcpie.GateStatus, hasMBR bool, mbr pfcpie.BitRate, hasMarking bool, dscp uint8) *pfcpserver.Session {
	sess := testSession()
	sess.PDRs[1].QERID = 1
	sess.PDRs[2].QERID = 1
	sess.QERs = map[uint32]*pfcpserver.QER{
		1: {ID: 1, Gate: gate, HasMBR: hasMBR, MBR: mbr},
	}
	if hasMarking {
		sess.FARs[2].HasTransportLevelMarking = true
		sess.FARs[2].DSCP = dscp
	}
	return sess
}

func TestPlanSession_QERGateOpen(t *testing.T) {
	sess := testSessionWithQER(pfcpie.GateStatus{UL: pfcpie.GateOpen, DL: pfcpie.GateOpen}, false, pfcpie.BitRate{}, false, 0)
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if !plan.ul[0].qer.GateOpen {
		t.Errorf("uplink qer.GateOpen = false, want true")
	}
	if !plan.dl[0].qer.GateOpen {
		t.Errorf("downlink qer.GateOpen = false, want true")
	}
}

func TestPlanSession_QERGateIsPerDirection(t *testing.T) {
	// Gate Status is per-direction (UL/DL) in the wire IE, and each
	// PDR/rule is already direction-specific — only the matching
	// direction's gate bit should apply. DL closed must not affect the
	// UL rule, and vice versa.
	sess := testSessionWithQER(pfcpie.GateStatus{UL: pfcpie.GateOpen, DL: pfcpie.GateClosed}, false, pfcpie.BitRate{}, false, 0)
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if !plan.ul[0].qer.GateOpen {
		t.Errorf("uplink qer.GateOpen = false, want true (UL gate is OPEN; DL being CLOSED must not affect it)")
	}
	if plan.dl[0].qer.GateOpen {
		t.Errorf("downlink qer.GateOpen = true, want false (DL gate is CLOSED)")
	}
}

func TestPlanSession_QERMBRPerDirection(t *testing.T) {
	sess := testSessionWithQER(pfcpie.GateStatus{UL: pfcpie.GateOpen, DL: pfcpie.GateOpen}, true, pfcpie.BitRate{UL: 1000, DL: 2000}, false, 0)
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if got := plan.ul[0].qer.MBRKbps; got != 1000 {
		t.Errorf("uplink qer.MBRKbps = %d, want 1000 (QER's UL component)", got)
	}
	if got := plan.dl[0].qer.MBRKbps; got != 2000 {
		t.Errorf("downlink qer.MBRKbps = %d, want 2000 (QER's DL component)", got)
	}
}

func TestPlanSession_QERNoMBR_Unlimited(t *testing.T) {
	sess := testSessionWithQER(pfcpie.GateStatus{UL: pfcpie.GateOpen, DL: pfcpie.GateOpen}, false, pfcpie.BitRate{}, false, 0)
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if plan.ul[0].qer.MBRKbps != 0 {
		t.Errorf("uplink qer.MBRKbps = %d, want 0 (no MBR IE = unlimited)", plan.ul[0].qer.MBRKbps)
	}
}

func TestPlanSession_TransportLevelMarking_OuterAndInner(t *testing.T) {
	sess := testSessionWithQER(pfcpie.GateStatus{UL: pfcpie.GateOpen, DL: pfcpie.GateOpen}, false, pfcpie.BitRate{}, true, 46)
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))

	// Uplink: the only marking point is the packet itself (see
	// ebpf/xdp_upf_gtpu.c's file header comment) — driven by the QER, not
	// the FAR, so an uplink PDR with no per-QER marking configured (only
	// the downlink FAR has Transport Level Marking here) gets none.
	if plan.ul[0].qer.DSCPEnabled {
		t.Errorf("uplink qer.DSCPEnabled = true, want false (marking was only set on the downlink FAR)")
	}

	// Downlink: both outer (QER.DSCP*) and inner (innerDSCP*) should be
	// set from the FAR's Transport Level Marking value.
	dl := plan.dl[0]
	if !dl.qer.DSCPEnabled || dl.qer.DSCPValue != 46 {
		t.Errorf("downlink outer marking = enabled=%v value=%d, want enabled=true value=46", dl.qer.DSCPEnabled, dl.qer.DSCPValue)
	}
	if !dl.innerDSCPEnabled || dl.innerDSCPValue != 46 {
		t.Errorf("downlink inner marking = enabled=%v value=%d, want enabled=true value=46", dl.innerDSCPEnabled, dl.innerDSCPValue)
	}
}

func TestPlanSession_NoQERAssociated_DefaultsOpenUnmarked(t *testing.T) {
	// A PDR with QERID==0 (pre-Phase-7 shape, or a session with no QoS
	// concept at all) must compile exactly as before Phase 7: open gate,
	// unlimited, unmarked.
	sess := testSession()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if !plan.ul[0].qer.GateOpen || plan.ul[0].qer.MBRKbps != 0 || plan.ul[0].qer.DSCPEnabled {
		t.Errorf("no-QER uplink default = %+v, want open/unlimited/unmarked", plan.ul[0].qer)
	}
	if !plan.dl[0].qer.GateOpen || plan.dl[0].qer.MBRKbps != 0 || plan.dl[0].qer.DSCPEnabled || plan.dl[0].innerDSCPEnabled {
		t.Errorf("no-QER downlink default = qer=%+v innerDSCPEnabled=%v, want open/unlimited/unmarked", plan.dl[0].qer, plan.dl[0].innerDSCPEnabled)
	}
}

// TestPlanSession_NoSDFFilter_CompilesWildcardDLFilter is the regression
// case for the pre-fix-up behavior: a downlink PDR with no SDF Filter (the
// default bearer's PDR 2 shape) must still compile to the zero DLFilter{}
// (wildcard) — the fix-up must not require every PDR to carry a filter.
func TestPlanSession_NoSDFFilter_CompilesWildcardDLFilter(t *testing.T) {
	sess := testSession()
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	if plan.dl[0].filter != (DLFilter{}) {
		t.Errorf("filter = %+v, want the zero value (wildcard)", plan.dl[0].filter)
	}
}

// TestPlanSession_SDFFilter_CompilesToSpecificDLFilter is this fix-up's
// core case: a downlink PDR with an SDF Filter (a dedicated bearer's PDI,
// TS 29.244 Table 7.5.2.2-2) must compile to the matching non-wildcard
// DLFilter, distinguishable from the default bearer's wildcard entry for
// the same UE IP.
func TestPlanSession_SDFFilter_CompilesToSpecificDLFilter(t *testing.T) {
	sess := testSession()
	sess.PDRs[2].HasSDFFilter = true
	sess.PDRs[2].SDFFilter = pfcpie.SDFFilter{Protocol: 17, RemotePort: 5060} // UDP/5060, e.g. SIP for a VoLTE QCI=1 bearer
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if len(plan.dl) != 1 {
		t.Fatalf("dl ops: got %d, want 1", len(plan.dl))
	}
	want := DLFilter{HasFilter: true, Protocol: 17, RemotePort: 5060}
	if plan.dl[0].filter != want {
		t.Errorf("filter = %+v, want %+v", plan.dl[0].filter, want)
	}
}

// TestPlanSession_DefaultAndDedicatedBearer_DistinctDLFilters covers two
// downlink PDRs for the same UE IP (default + dedicated bearer, the real
// shape internal/smf/dataplane.PFCPProvisioner produces) compiling to two
// distinguishable BPF map entries rather than colliding on one.
func TestPlanSession_DefaultAndDedicatedBearer_DistinctDLFilters(t *testing.T) {
	sess := testSession()
	ueIP := sess.PDRs[2].UEIP
	sess.PDRs[4] = &pfcpserver.PDR{
		ID: 4, SourceInterface: pfcpie.InterfaceCore, UEIP: ueIP, FARID: 2,
		HasSDFFilter: true, SDFFilter: pfcpie.SDFFilter{Protocol: 6, RemotePort: 443},
	}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if len(plan.dl) != 2 {
		t.Fatalf("dl ops: got %d, want 2", len(plan.dl))
	}
	if plan.dl[0].filter == plan.dl[1].filter {
		t.Errorf("default and dedicated bearer DL ops compiled to the same filter %+v — they would collide on one BPF map entry", plan.dl[0].filter)
	}
}
