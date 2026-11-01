package bpf

import (
	"net/netip"
	"testing"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// Audit C-4: quota action (TS 29.244 §5.2.2.2.1), redirect (§5.4.7) and
// allow-list compilation.

// c4Session is testSession with a URR on both default PDRs (precedence
// 100/200, as internal/smf/dataplane provisions them), plus a quota-action
// FAR 5.
func c4Session(exhausted bool, qa *pfcpserver.FAR) *pfcpserver.Session {
	sess := testSession()
	sess.PDRs[1].Precedence, sess.PDRs[1].URRID = 100, 1
	sess.PDRs[2].Precedence, sess.PDRs[2].URRID = 200, 1
	sess.URRs = map[uint32]*pfcpserver.URR{1: {ID: 1, HasQuota: true, QuotaExhausted: exhausted}}
	if qa != nil {
		sess.FARs[qa.ID] = qa
		sess.URRs[1].QuotaActionFARID = qa.ID
	}
	return sess
}

func redirectFAR(addrType uint8) *pfcpserver.FAR {
	return &pfcpserver.FAR{ID: 5, ApplyAction: pfcpie.ApplyActionFORW, DestInterface: pfcpie.InterfaceAccess,
		HasRedirect: true, Redirect: pfcpie.RedirectInformation{AddressType: addrType, Address: "http://portal/"}}
}

func TestPlanSession_QuotaAction(t *testing.T) {
	gw := netip.MustParseAddr("192.0.2.1")
	for _, c := range []struct {
		name   string
		sess   *pfcpserver.Session
		ul, dl uint8
	}{
		{"quota left, quota action unused", c4Session(false, redirectFAR(pfcpie.RedirectAddressURL)), ActionForward, ActionForward},
		{"exhausted, no quota action: stop forwarding", c4Session(true, nil), ActionDrop, ActionDrop},
		{"exhausted, DROP quota action", c4Session(true, &pfcpserver.FAR{ID: 5, ApplyAction: pfcpie.ApplyActionDROP}), ActionDrop, ActionDrop},
		{"exhausted, redirect quota action: uplink redirects, downlink drops", c4Session(true, redirectFAR(pfcpie.RedirectAddressURL)), ActionRedirect, ActionDrop},
		{"exhausted, IPv4 redirect", c4Session(true, redirectFAR(pfcpie.RedirectAddressIPv4)), ActionRedirect, ActionDrop},
		{"exhausted, SIP URI redirect cannot be answered: drop", c4Session(true, redirectFAR(pfcpie.RedirectAddressSIPURI)), ActionDrop, ActionDrop},
		{"exhausted, FORW quota action forwards", c4Session(true, &pfcpserver.FAR{ID: 5, ApplyAction: pfcpie.ApplyActionFORW}), ActionForward, ActionDrop},
		{"exhausted, redirect FAR with Outer Header Creation: downlink still drops (§5.4.7 redirects uplink traffic)", c4Session(true, &pfcpserver.FAR{
			ID: 5, ApplyAction: pfcpie.ApplyActionFORW, HasRedirect: true, Redirect: pfcpie.RedirectInformation{AddressType: pfcpie.RedirectAddressURL, Address: "http://p/"},
			HasOHC: true, OHCDesc: pfcpie.OHCDescGTPUUDPIPv4, OHCTEID: 9, OHCIPv4: netip.MustParseAddr("192.0.2.10")}), ActionRedirect, ActionDrop},
	} {
		plan := planSession(c.sess, gw)
		if len(plan.ul) != 1 || len(plan.dl) != 1 {
			t.Fatalf("%s: plan %+v", c.name, plan)
		}
		if plan.ul[0].action != c.ul || plan.dl[0].action != c.dl {
			t.Fatalf("%s: actions ul=%d dl=%d, want %d %d", c.name, plan.ul[0].action, plan.dl[0].action, c.ul, c.dl)
		}
	}
}

// withAllowList adds what internal/smf/dataplane installs for a
// restriction: uplink PDRs 32/33 on the default TEID (Traffic Endpoint)
// and downlink PDRs 64/65, all out-ranking the default PDRs, plus a deny
// FAR 6.
func withAllowList(sess *pfcpserver.Session) *pfcpserver.Session {
	teid, ue := sess.PDRs[1].LocalTEID, sess.PDRs[2].UEIP
	dns := pfcpie.SDFFilter{Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.53/32"), RemotePort: 53}
	portal := pfcpie.SDFFilter{Remote: netip.MustParsePrefix("203.0.113.0/24")}
	sess.FARs[6] = &pfcpserver.FAR{ID: 6, ApplyAction: pfcpie.ApplyActionDROP}
	sess.PDRs[32] = &pfcpserver.PDR{ID: 32, Precedence: 1, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: teid, FARID: 1, HasTrafficEndpoint: true, HasSDFFilter: true, SDFFilter: dns}
	sess.PDRs[33] = &pfcpserver.PDR{ID: 33, Precedence: 2, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: teid, FARID: 6, HasTrafficEndpoint: true, HasSDFFilter: true, SDFFilter: portal}
	sess.PDRs[64] = &pfcpserver.PDR{ID: 64, Precedence: 1, SourceInterface: pfcpie.InterfaceCore, UEIP: ue, FARID: 2, HasSDFFilter: true, SDFFilter: dns}
	sess.PDRs[65] = &pfcpserver.PDR{ID: 65, Precedence: 2, SourceInterface: pfcpie.InterfaceCore, UEIP: ue, FARID: 2, HasSDFFilter: true, SDFFilter: portal}
	return sess
}

func TestPlanSession_AllowList(t *testing.T) {
	sess := withAllowList(c4Session(true, redirectFAR(pfcpie.RedirectAddressURL)))
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if len(plan.skipped) != 0 {
		t.Fatalf("skipped %v", plan.skipped)
	}
	if len(plan.ul) != 1 || plan.ul[0].pdrID != 1 || plan.ul[0].action != ActionRedirect {
		t.Fatalf("uplink plan %+v: want one rule, PDR 1, redirect", plan.ul)
	}
	ulf := plan.ul[0].filters
	if len(ulf) != 2 || ulf[0].pdrID != 32 || ulf[1].pdrID != 33 {
		t.Fatalf("uplink allow-list %+v: want PDRs 32, 33 in precedence order", ulf)
	}
	if f := ulf[0].filter; f.Action != ActionForward || f.Protocol != 17 || f.RemotePortLo != 53 || f.RemotePortHi != 53 ||
		f.LocalPortLo != 0 || f.LocalPortHi != 0xFFFF || f.Remote != netip.MustParsePrefix("198.51.100.53/32") {
		t.Fatalf("uplink DNS filter %+v", f)
	}
	if f := ulf[1].filter; f.Action != ActionDrop || f.Protocol != 0 || f.RemotePortLo != 0 || f.RemotePortHi != 0xFFFF {
		t.Fatalf("uplink deny filter (FAR 6 DROP) %+v", f)
	}
	if len(plan.dl) != 1 || plan.dl[0].action != ActionDrop {
		t.Fatalf("downlink plan %+v: want one wildcard rule, drop", plan.dl)
	}
	dlf := plan.dl[0].filters
	if len(dlf) != 2 || dlf[0].filter.Action != ActionForward || dlf[0].filter.PeerTEID != 0xCAFEBABE ||
		dlf[0].filter.PeerIP != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("downlink allow-list %+v: want forwarding toward FAR 2's peer", dlf)
	}

	// Lifting the restriction: a new quota re-opens the rule; the allow-
	// list PDRs, removed by the SMF, no longer appear.
	for _, id := range []uint16{32, 33, 64, 65} {
		delete(sess.PDRs, id)
	}
	sess.URRs[1].QuotaExhausted = false
	plan = planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if plan.ul[0].action != ActionForward || len(plan.ul[0].filters) != 0 || plan.dl[0].action != ActionForward || len(plan.dl[0].filters) != 0 {
		t.Fatalf("after restore: %+v", plan)
	}
}

// TestPlanSession_AllowListPrecedence: an SDF PDR that does not out-rank
// the rule never matches (TS 29.244 §5.2.1), so it is not in the list;
// an uplink SDF PDR on a TEID with no rule is skipped.
func TestPlanSession_AllowListPrecedence(t *testing.T) {
	sess := c4Session(false, nil)
	sess.PDRs[40] = &pfcpserver.PDR{ID: 40, Precedence: 300, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: sess.PDRs[1].LocalTEID, FARID: 1,
		HasSDFFilter: true, SDFFilter: pfcpie.SDFFilter{Protocol: 6}}
	sess.PDRs[41] = &pfcpserver.PDR{ID: 41, Precedence: 1, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: 0x77, FARID: 1,
		HasSDFFilter: true, SDFFilter: pfcpie.SDFFilter{Protocol: 6}}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if len(plan.ul) != 1 || len(plan.ul[0].filters) != 0 {
		t.Fatalf("uplink %+v: PDR 40 is out-ranked by the rule", plan.ul)
	}
	if len(plan.skipped) != 1 || plan.skipped[0] != 41 {
		t.Fatalf("skipped %v, want [41]", plan.skipped)
	}
}

// TestPlanSession_AllowListOnDedicatedEntry: a dedicated bearer's specific
// downlink entry also carries the allow-list PDRs that out-rank it, so
// the highest-precedence PDR still decides when its key matches first.
func TestPlanSession_AllowListOnDedicatedEntry(t *testing.T) {
	sess := withAllowList(withDedicatedBearer(c4Session(true, nil), 0x55))
	sess.PDRs[4].Precedence = 50
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	var dedicated, wildcard *dlOp
	for i := range plan.dl {
		if plan.dl[i].filter.HasFilter {
			dedicated = &plan.dl[i]
		} else {
			wildcard = &plan.dl[i]
		}
	}
	if dedicated == nil || wildcard == nil || len(dedicated.filters) != 2 || len(wildcard.filters) != 2 {
		t.Fatalf("plan %+v", plan.dl)
	}
}

// TestCompilerSync_AllowListLifecycle: entries are installed under the
// rule's set (its counter ID), shrink with the list, and are all removed
// with the session; their PDRs get counters.
func TestCompilerSync_AllowListLifecycle(t *testing.T) {
	c, m := newTestCompiler()
	sess := withAllowList(c4Session(true, redirectFAR(pfcpie.RedirectAddressURL)))
	if err := c.InstallSession(sess); err != nil {
		t.Fatalf("InstallSession: %v", err)
	}
	teid := sess.PDRs[1].LocalTEID
	fs := m.ulSets[teid]
	if fs.N != 2 || fs.ID != c.CounterID(sess.UPSEID, 1) || m.ulAct[teid] != ActionRedirect {
		t.Fatalf("uplink rule set %+v action %d", fs, m.ulAct[teid])
	}
	if f, ok := m.filters[[2]uint32{fs.ID, 0}]; !ok || f.CounterID != c.CounterID(sess.UPSEID, 32) || !m.stats[f.CounterID] {
		t.Fatalf("filter 0 %+v, counter for PDR 32 %d", f, c.CounterID(sess.UPSEID, 32))
	}
	if len(m.filters) != 4 {
		t.Fatalf("%d filter entries, want 4 (2 uplink, 2 downlink)", len(m.filters))
	}

	upd := copyForTest(sess)
	delete(upd.PDRs, 33)
	if err := c.UpdateSession(upd); err != nil {
		t.Fatalf("UpdateSession: %v", err)
	}
	if m.ulSets[teid].N != 1 || len(m.filters) != 3 {
		t.Fatalf("after removing PDR 33: set %+v, %d entries", m.ulSets[teid], len(m.filters))
	}
	if c.CounterID(sess.UPSEID, 33) != 0 {
		t.Fatal("PDR 33's counter not released")
	}

	if err := c.RemoveSession(upd); err != nil {
		t.Fatalf("RemoveSession: %v", err)
	}
	if len(m.filters) != 0 {
		t.Fatalf("%d filter entries left after RemoveSession", len(m.filters))
	}
}

// TestCompilerSync_TooManyFilters: a list longer than the XDP program's
// bound is rejected as a rule failure, not silently truncated.
func TestCompilerSync_TooManyFilters(t *testing.T) {
	c, _ := newTestCompiler()
	sess := c4Session(true, nil)
	for i := 0; i <= MaxFilters; i++ {
		id := uint16(100 + i)
		sess.PDRs[id] = &pfcpserver.PDR{ID: id, Precedence: uint32(i), SourceInterface: pfcpie.InterfaceAccess,
			LocalTEID: sess.PDRs[1].LocalTEID, FARID: 1, HasSDFFilter: true, SDFFilter: pfcpie.SDFFilter{Protocol: 6, RemotePort: uint16(1000 + i)}}
	}
	if err := c.InstallSession(sess); err == nil {
		t.Fatal("InstallSession accepted more allow-list entries than the dataplane supports")
	}
}

func copyForTest(sess *pfcpserver.Session) *pfcpserver.Session {
	cp := *sess
	cp.PDRs = map[uint16]*pfcpserver.PDR{}
	for id, p := range sess.PDRs {
		q := *p
		cp.PDRs[id] = &q
	}
	return &cp
}
