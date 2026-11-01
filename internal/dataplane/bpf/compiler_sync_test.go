package bpf

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// fakeMaps is an in-memory ruleMaps: it records exactly which UL/DL map
// entries and stats counters the compiler has installed, so the
// allocation/diff/ownership logic is testable without loading BPF.
type fakeMaps struct {
	ul    map[uint32]uint32 // TEID -> counter ID
	dl    map[dlKey]uint32  // key -> counter ID
	stats map[uint32]bool
	// failTEID makes InstallULRule fail for that TEID (e.g. a full map).
	failTEID uint32
	// filters is the allow-list map (audit C-4); ulSets/dlSets the set
	// each installed rule points at.
	filters map[[2]uint32]Filter
	ulSets  map[uint32]FilterSetRef
	dlSets  map[dlKey]FilterSetRef
	ulAct   map[uint32]uint8
	dlAct   map[dlKey]uint8
	// qers is the shared QER bucket map (audit M-3/M-15): slot -> MBR;
	// qerWrites counts InstallQER calls; ulQER/dlQER each rule's QER.
	qers      map[uint32]uint32
	qerWrites int
	ulQER     map[uint32]QER
	dlQER     map[dlKey]QER
}

func newFakeMaps() *fakeMaps {
	return &fakeMaps{ul: map[uint32]uint32{}, dl: map[dlKey]uint32{}, stats: map[uint32]bool{},
		filters: map[[2]uint32]Filter{}, ulSets: map[uint32]FilterSetRef{}, dlSets: map[dlKey]FilterSetRef{},
		ulAct: map[uint32]uint8{}, dlAct: map[dlKey]uint8{},
		qers: map[uint32]uint32{}, ulQER: map[uint32]QER{}, dlQER: map[dlKey]QER{}}
}

func (f *fakeMaps) InstallULRule(teid uint32, _, _ netip.Addr, action uint8, counterID uint32, q QER, fs FilterSetRef) error {
	if teid == f.failTEID {
		return errors.New("map full")
	}
	f.ul[teid] = counterID
	f.ulQER[teid] = q
	f.ulSets[teid] = fs
	f.ulAct[teid] = action
	return nil
}
func (f *fakeMaps) InstallFilter(set, idx uint32, fl Filter) error {
	f.filters[[2]uint32{set, idx}] = fl
	return nil
}
func (f *fakeMaps) RemoveFilter(set, idx uint32) error {
	delete(f.filters, [2]uint32{set, idx})
	return nil
}
func (f *fakeMaps) RemoveULRule(teid uint32) error { delete(f.ul, teid); return nil }
func (f *fakeMaps) installDL(ip netip.Addr, v6 bool, fl DLFilter, counterID uint32, action uint8, q QER, fs FilterSetRef) error {
	k := dlKey{ueIP: ip, isV6: v6, protocol: fl.Protocol, remotePort: fl.RemotePort}
	f.dl[k] = counterID
	f.dlQER[k] = q
	f.dlSets[k] = fs
	f.dlAct[k] = action
	return nil
}
func (f *fakeMaps) InstallDLRule(ip netip.Addr, fl DLFilter, _ uint32, _, _ netip.Addr, action uint8, counterID uint32, q QER, _ bool, _ uint8, fs FilterSetRef) error {
	return f.installDL(ip, false, fl, counterID, action, q, fs)
}
func (f *fakeMaps) InstallDL6Rule(ip netip.Addr, fl DLFilter, _ uint32, _, _ netip.Addr, action uint8, counterID uint32, q QER, _ bool, _ uint8, fs FilterSetRef) error {
	return f.installDL(ip, true, fl, counterID, action, q, fs)
}
func (f *fakeMaps) RemoveDLRule(ip netip.Addr, fl DLFilter) error {
	delete(f.dl, dlKey{ueIP: ip, protocol: fl.Protocol, remotePort: fl.RemotePort})
	return nil
}
func (f *fakeMaps) RemoveDL6Rule(ip netip.Addr, fl DLFilter) error {
	delete(f.dl, dlKey{ueIP: ip, isV6: true, protocol: fl.Protocol, remotePort: fl.RemotePort})
	return nil
}
func (f *fakeMaps) InitStats(id uint32) error   { f.stats[id] = true; return nil }
func (f *fakeMaps) RemoveStats(id uint32) error { delete(f.stats, id); return nil }
func (f *fakeMaps) InstallQER(slot, mbr uint32) error {
	f.qers[slot] = mbr
	f.qerWrites++
	return nil
}
func (f *fakeMaps) RemoveQER(slot uint32) error { delete(f.qers, slot); return nil }

func newTestCompiler() (*Compiler, *fakeMaps) {
	m := newFakeMaps()
	return newCompiler(m, netip.MustParseAddr("192.0.2.1"), slog.New(slog.NewTextHandler(io.Discard, nil))), m
}

// sessionN builds a default-bearer session (uplink PDR 1, downlink PDR 2)
// with values unique to n.
func sessionN(n int) *pfcpserver.Session {
	sess := testSession()
	sess.UPSEID = uint64(n) + 1
	sess.PDRs[1].LocalTEID = uint32(n) + 1
	sess.PDRs[2].UEIP = netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
	return sess
}

// withDedicatedBearer adds PDRs 3 (uplink) and 4 (downlink, SDF-filtered)
// as internal/smf/dataplane.ProvisionBearer would.
func withDedicatedBearer(sess *pfcpserver.Session, teid uint32) *pfcpserver.Session {
	sess.PDRs[3] = &pfcpserver.PDR{ID: 3, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: teid, FARID: 1}
	sess.PDRs[4] = &pfcpserver.PDR{ID: 4, SourceInterface: pfcpie.InterfaceCore, UEIP: sess.PDRs[2].UEIP, FARID: 2,
		HasSDFFilter: true, SDFFilter: pfcpie.SDFFilter{Protocol: 17, RemotePort: 5060}}
	return sess
}

// TestCompiler_CounterIDsUniqueAcrossSessions is the audit H-7 regression:
// the old FNV-32 hash of (UP-SEID, PDR ID) collides at scale, so unrelated
// sessions shared byte counters. Allocated IDs never collide.
func TestCompiler_CounterIDsUniqueAcrossSessions(t *testing.T) {
	c, m := newTestCompiler()
	seen := map[uint32]string{}
	const sessions = 50000
	for n := 0; n < sessions; n++ {
		sess := sessionN(n)
		if err := c.InstallSession(sess); err != nil {
			t.Fatalf("InstallSession: %v", err)
		}
		for _, pdrID := range []uint16{1, 2} {
			id := c.CounterID(sess.UPSEID, pdrID)
			if id == 0 {
				t.Fatalf("session %d PDR %d has no counter ID", n, pdrID)
			}
			if prev, dup := seen[id]; dup {
				t.Fatalf("counter ID %d assigned twice (%s and session %d PDR %d)", id, prev, n, pdrID)
			}
			seen[id] = "earlier PDR"
		}
	}
	if len(m.stats) != 2*sessions {
		t.Fatalf("stats entries = %d, want %d", len(m.stats), 2*sessions)
	}
	if got := c.CounterID(0xFFFFFFFF, 1); got != 0 {
		t.Fatalf("CounterID for unknown session = %d, want 0", got)
	}
}

// TestCompiler_UpdateRemovesStaleRules is the audit H-2 regression: a
// dedicated bearer's Remove PDR must remove its uplink TEID entry, its
// SDF-filtered downlink entry and its counters, while the default
// bearer's entries keep their counter IDs.
func TestCompiler_UpdateRemovesStaleRules(t *testing.T) {
	c, m := newTestCompiler()
	sess := withDedicatedBearer(sessionN(1), 0xD00D)
	if err := c.InstallSession(sess); err != nil {
		t.Fatalf("InstallSession: %v", err)
	}
	defaultUL, defaultDL := c.CounterID(sess.UPSEID, 1), c.CounterID(sess.UPSEID, 2)
	dedUL, dedDL := c.CounterID(sess.UPSEID, 3), c.CounterID(sess.UPSEID, 4)
	if len(m.ul) != 2 || len(m.dl) != 2 || len(m.stats) != 4 {
		t.Fatalf("after install: ul=%d dl=%d stats=%d, want 2/2/4", len(m.ul), len(m.dl), len(m.stats))
	}

	delete(sess.PDRs, 3)
	delete(sess.PDRs, 4)
	if err := c.UpdateSession(sess); err != nil {
		t.Fatalf("UpdateSession: %v", err)
	}
	if _, ok := m.ul[0xD00D]; ok {
		t.Fatal("removed dedicated bearer's uplink TEID is still in the UL map")
	}
	if len(m.dl) != 1 {
		t.Fatalf("DL entries = %d, want 1 (the SDF-filtered dedicated entry must be gone)", len(m.dl))
	}
	if m.stats[dedUL] || m.stats[dedDL] {
		t.Fatal("removed PDRs' counters still exist")
	}
	if c.CounterID(sess.UPSEID, 1) != defaultUL || c.CounterID(sess.UPSEID, 2) != defaultDL {
		t.Fatal("default bearer PDRs changed counter ID across an update — their usage history would be lost")
	}
	if !m.stats[defaultUL] || !m.stats[defaultDL] {
		t.Fatal("default bearer counters were removed")
	}
}

// TestCompiler_NeverRemovesAnotherSessionsKey: the UPF frees a removed
// PDR's TEID before calling UpdateSession, and the SMF releases a UE IP
// before the old session's PFCP deletion completes, so another session can
// install the same map key first. Only the key's current owner may remove
// it.
func TestCompiler_NeverRemovesAnotherSessionsKey(t *testing.T) {
	c, m := newTestCompiler()
	a := withDedicatedBearer(sessionN(1), 0xD00D)
	if err := c.InstallSession(a); err != nil {
		t.Fatalf("Install A: %v", err)
	}

	// A's dedicated bearer is removed; its TEID is re-allocated to B and
	// B is installed before A's UpdateSession runs.
	b := sessionN(2)
	b.PDRs[1].LocalTEID = 0xD00D
	if err := c.InstallSession(b); err != nil {
		t.Fatalf("Install B: %v", err)
	}
	delete(a.PDRs, 3)
	delete(a.PDRs, 4)
	if err := c.UpdateSession(a); err != nil {
		t.Fatalf("Update A: %v", err)
	}
	if got, ok := m.ul[0xD00D]; !ok || got != c.CounterID(b.UPSEID, 1) {
		t.Fatalf("B's uplink entry = %d,%v — A's update removed a TEID it no longer owned", got, ok)
	}

	// A is being deleted; its UE IP is re-allocated to C and C is
	// installed before A's RemoveSession runs.
	cs := sessionN(3)
	cs.PDRs[2].UEIP = a.PDRs[2].UEIP
	if err := c.InstallSession(cs); err != nil {
		t.Fatalf("Install C: %v", err)
	}
	if err := c.RemoveSession(a); err != nil {
		t.Fatalf("Remove A: %v", err)
	}
	if got, ok := m.dl[dlKey{ueIP: cs.PDRs[2].UEIP}]; !ok || got != c.CounterID(cs.UPSEID, 2) {
		t.Fatalf("C's downlink entry = %d,%v — A's removal deleted a UE IP key it no longer owned", got, ok)
	}
	if _, ok := m.ul[a.PDRs[1].LocalTEID]; ok {
		t.Fatal("A's own uplink entry survived RemoveSession")
	}
}

// TestCompiler_RemoveSessionFreesCounters: removal deletes every entry the
// session installed (including ones from earlier updates) and frees its
// counter IDs for re-use.
func TestCompiler_RemoveSessionFreesCounters(t *testing.T) {
	c, m := newTestCompiler()
	sess := sessionN(1)
	if err := c.InstallSession(sess); err != nil {
		t.Fatalf("Install: %v", err)
	}
	ids := map[uint32]bool{c.CounterID(sess.UPSEID, 1): true, c.CounterID(sess.UPSEID, 2): true}
	if err := c.RemoveSession(sess); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(m.ul) != 0 || len(m.dl) != 0 || len(m.stats) != 0 {
		t.Fatalf("after remove: ul=%d dl=%d stats=%d, want all 0", len(m.ul), len(m.dl), len(m.stats))
	}
	if c.CounterID(sess.UPSEID, 1) != 0 {
		t.Fatal("CounterID still resolves for a removed session")
	}
	next := sessionN(2)
	if err := c.InstallSession(next); err != nil {
		t.Fatalf("Install next: %v", err)
	}
	if !ids[c.CounterID(next.UPSEID, 1)] || !ids[c.CounterID(next.UPSEID, 2)] {
		t.Fatal("freed counter IDs were not re-used")
	}
}

// TestPlanSession_QuotaExhaustedDrops is the audit C-4 compile step: a PDR
// whose URR has exhausted its Volume Quota compiles to DROP in both
// directions (TS 29.244 §5.2.2.2.1 "stop forwarding packets"); renewing
// the quota (QuotaExhausted=false) restores the FAR's action.
func TestPlanSession_QuotaExhaustedDrops(t *testing.T) {
	sess := testSession()
	sess.PDRs[1].URRID = 1
	sess.PDRs[2].URRID = 1
	sess.URRs = map[uint32]*pfcpserver.URR{1: {ID: 1, HasQuota: true, QuotaExhausted: true}}
	plan := planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if plan.ul[0].action != ActionDrop || plan.dl[0].action != ActionDrop {
		t.Fatalf("exhausted: ul=%d dl=%d, want both ActionDrop", plan.ul[0].action, plan.dl[0].action)
	}
	sess.URRs[1].QuotaExhausted = false
	plan = planSession(sess, netip.MustParseAddr("192.0.2.1"))
	if plan.ul[0].action != ActionForward || plan.dl[0].action != ActionForward {
		t.Fatalf("renewed: ul=%d dl=%d, want both ActionForward", plan.ul[0].action, plan.dl[0].action)
	}
}

// TestCompiler_InstallFailureNamesTheRule is the compiler half of audit
// H-4: a failed map write is returned as a pfcpserver.RuleFailure naming
// the PDR, so the UPF can reject with Cause 73 and the Failed Rule ID —
// and RemoveSession then clears whatever was partially installed.
func TestCompiler_InstallFailureNamesTheRule(t *testing.T) {
	c, m := newTestCompiler()
	sess := withDedicatedBearer(sessionN(1), 0xD00D)
	m.failTEID = 0xD00D // PDR 3's uplink TEID
	err := c.InstallSession(sess)
	var rf *pfcpserver.RuleFailure
	if !errors.As(err, &rf) || rf.RuleType != pfcpie.RuleIDTypePDR || rf.RuleID != 3 {
		t.Fatalf("InstallSession error = %v, want RuleFailure for PDR 3", err)
	}
	if err := c.RemoveSession(sess); err != nil {
		t.Fatalf("RemoveSession: %v", err)
	}
	if len(m.ul) != 0 || len(m.dl) != 0 || len(m.stats) != 0 {
		t.Fatalf("after cleanup: ul=%d dl=%d stats=%d, want all 0", len(m.ul), len(m.dl), len(m.stats))
	}
}
