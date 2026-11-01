package bpf

import (
	"errors"
	"net/netip"
	"testing"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// Audit M-3/M-15: a QER's MBR is one shared token bucket for every BPF
// entry compiled from the PDRs it is associated with (TS 29.244 §5.4.4:
// "associating the session level QER to all the PDRs defined for the
// session"), not one bucket per map entry.

func open() pfcpie.GateStatus { return pfcpie.GateStatus{UL: pfcpie.GateOpen, DL: pfcpie.GateOpen} }

// ambrSession: a dual-stack default bearer whose PDRs reference APN-AMBR
// QER 1 (UL 1000 / DL 2000 kbps).
func ambrSession() *pfcpserver.Session {
	sess := testDualStackSession()
	sess.PDRs[1].QERIDs = []uint32{1}
	sess.PDRs[2].QERIDs = []uint32{1}
	sess.QERs = map[uint32]*pfcpserver.QER{1: {ID: 1, Gate: open(), HasMBR: true, MBR: pfcpie.BitRate{UL: 1000, DL: 2000}}}
	return sess
}

func dlQER(m *fakeMaps, ip string, v6 bool) QER {
	return m.dlQER[dlKey{ueIP: netip.MustParseAddr(ip), isV6: v6}]
}

// TestSync_DualStackSharesOneDownlinkBucket: the IPv4 and IPv6 downlink
// entries of one PDR police against the same bucket; uplink has its own
// (one bucket per QER and direction).
func TestSync_DualStackSharesOneDownlinkBucket(t *testing.T) {
	c, m := newTestCompiler()
	if err := c.InstallSession(ambrSession()); err != nil {
		t.Fatal(err)
	}
	v4, v6 := dlQER(m, "10.45.0.2", false), dlQER(m, "2001:db8:45::2", true)
	ul := m.ulQER[0xDEADBEEF]
	if v4.Slots[0] == 0 || v4.Slots != v6.Slots {
		t.Fatalf("downlink slots v4 %v v6 %v, want one shared slot", v4.Slots, v6.Slots)
	}
	if ul.Slots[0] == 0 || ul.Slots[0] == v4.Slots[0] {
		t.Fatalf("uplink slot %v, want its own (downlink %v)", ul.Slots, v4.Slots)
	}
	if m.qers[ul.Slots[0]] != 1000 || m.qers[v4.Slots[0]] != 2000 {
		t.Fatalf("buckets %v, want UL 1000 DL 2000", m.qers)
	}
	if len(m.qers) != 2 {
		t.Fatalf("%d buckets, want 2", len(m.qers))
	}
}

// TestSync_BucketKeptAcrossUpdates: an update that leaves the MBR alone
// does not rewrite (refill) the bucket; a new MBR does, in the same slot.
func TestSync_BucketKeptAcrossUpdates(t *testing.T) {
	c, m := newTestCompiler()
	sess := ambrSession()
	if err := c.InstallSession(sess); err != nil {
		t.Fatal(err)
	}
	slot := m.ulQER[0xDEADBEEF].Slots[0]
	writes := m.qerWrites
	if err := c.UpdateSession(sess); err != nil {
		t.Fatal(err)
	}
	if m.qerWrites != writes {
		t.Fatalf("unchanged update rewrote %d buckets", m.qerWrites-writes)
	}
	sess.QERs[1].MBR = pfcpie.BitRate{UL: 3000, DL: 2000}
	if err := c.UpdateSession(sess); err != nil {
		t.Fatal(err)
	}
	if m.qerWrites != writes+1 || m.qers[slot] != 3000 || m.ulQER[0xDEADBEEF].Slots[0] != slot {
		t.Fatalf("after UL MBR change: writes +%d, bucket %d in slot %v, want +1, 3000, same slot %d",
			m.qerWrites-writes, m.qers[slot], m.ulQER[0xDEADBEEF].Slots, slot)
	}
}

// TestSync_BucketsFreed: removing the MBR, then the session, removes the
// buckets.
func TestSync_BucketsFreed(t *testing.T) {
	c, m := newTestCompiler()
	sess := ambrSession()
	if err := c.InstallSession(sess); err != nil {
		t.Fatal(err)
	}
	sess.QERs[1].MBR = pfcpie.BitRate{UL: 1000} // DL now unlimited
	if err := c.UpdateSession(sess); err != nil {
		t.Fatal(err)
	}
	if len(m.qers) != 1 || dlQER(m, "10.45.0.2", false).Slots[0] != 0 {
		t.Fatalf("buckets %v, v4 DL slots %v; want only the UL bucket", m.qers, dlQER(m, "10.45.0.2", false).Slots)
	}
	if err := c.RemoveSession(sess); err != nil {
		t.Fatal(err)
	}
	if len(m.qers) != 0 {
		t.Fatalf("buckets after RemoveSession: %v", m.qers)
	}
}

// TestSync_SeveralQERsAndGates: a PDR with a bearer QER and the APN-AMBR
// QER is policed by both, and its gate is closed if either is.
func TestSync_SeveralQERsAndGates(t *testing.T) {
	c, m := newTestCompiler()
	sess := ambrSession()
	sess.QERs[2] = &pfcpserver.QER{ID: 2, Gate: pfcpie.GateStatus{UL: pfcpie.GateClosed, DL: pfcpie.GateOpen}, HasMBR: true, MBR: pfcpie.BitRate{UL: 64, DL: 128}}
	sess.PDRs[1].QERIDs = []uint32{2, 1}
	sess.PDRs[2].QERIDs = []uint32{2, 1}
	if err := c.InstallSession(sess); err != nil {
		t.Fatal(err)
	}
	ul, dl := m.ulQER[0xDEADBEEF], dlQER(m, "10.45.0.2", false)
	if ul.GateOpen || !dl.GateOpen {
		t.Fatalf("gates UL %v DL %v, want closed / open", ul.GateOpen, dl.GateOpen)
	}
	if m.qers[ul.Slots[0]] != 64 || m.qers[ul.Slots[1]] != 1000 || m.qers[dl.Slots[0]] != 128 || m.qers[dl.Slots[1]] != 2000 {
		t.Fatalf("UL slots %v DL slots %v buckets %v", ul.Slots, dl.Slots, m.qers)
	}
}

// TestSync_TooManyQERsIsARuleFailure: a third MBR-carrying QER cannot be
// enforced, which is reported against the PDR (audit H-4) rather than
// silently ignored.
func TestSync_TooManyQERsIsARuleFailure(t *testing.T) {
	c, _ := newTestCompiler()
	sess := ambrSession()
	for id := uint32(2); id <= 3; id++ {
		sess.QERs[id] = &pfcpserver.QER{ID: id, Gate: open(), HasMBR: true, MBR: pfcpie.BitRate{UL: 10, DL: 10}}
	}
	sess.PDRs[1].QERIDs = []uint32{1, 2, 3}
	err := c.InstallSession(sess)
	var rf *pfcpserver.RuleFailure
	if !errors.As(err, &rf) || rf.RuleType != pfcpie.RuleIDTypePDR || rf.RuleID != 1 {
		t.Fatalf("err %v, want a rule failure for PDR 1", err)
	}
}

// TestSync_FilterHasItsOwnQoS (audit M-15): an SDF-filtered PDR listed on
// another rule's allow-list is policed by its own QER and marked with its
// own FAR's DSCP.
func TestSync_FilterHasItsOwnQoS(t *testing.T) {
	c, m := newTestCompiler()
	sess := ambrSession()
	sess.QERs[0x101] = &pfcpserver.QER{ID: 0x101, Gate: open(), HasMBR: true, MBR: pfcpie.BitRate{UL: 64, DL: 96}}
	sess.FARs[0x201] = &pfcpserver.FAR{ID: 0x201, ApplyAction: pfcpie.ApplyActionFORW, HasOHC: true, OHCDesc: pfcpie.OHCDescGTPUUDPIPv4,
		OHCTEID: 0x77, OHCIPv4: netip.MustParseAddr("192.0.2.10"), HasTransportLevelMarking: true, DSCP: 46}
	// Not key-expressible (a remote address), so it becomes an allow-list
	// entry of the default bearer's downlink rules.
	sess.PDRs[0x1011] = &pfcpserver.PDR{ID: 0x1011, Precedence: 10, SourceInterface: pfcpie.InterfaceCore, UEIP: sess.PDRs[2].UEIP,
		FARID: 0x201, QERIDs: []uint32{0x101}, HasSDFFilter: true,
		SDFFilter: pfcpie.SDFFilter{Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.0/24"), RemotePort: 5004}}
	sess.PDRs[2].Precedence = 200
	if err := c.InstallSession(sess); err != nil {
		t.Fatal(err)
	}
	var found *Filter
	for _, f := range m.filters {
		if f.PeerTEID == 0x77 {
			f := f
			found = &f
		}
	}
	if found == nil {
		t.Fatalf("no allow-list entry for the dedicated SDF filter: %v", m.filters)
	}
	if !found.QER.GateOpen || !found.QER.DSCPEnabled || found.QER.DSCPValue != 46 || m.qers[found.QER.Slots[0]] != 96 || found.QER.Slots[1] != 0 {
		t.Fatalf("filter QER %+v (bucket %d), want DSCP 46 and only its 96 kbps bearer bucket", found.QER, m.qers[found.QER.Slots[0]])
	}
}
