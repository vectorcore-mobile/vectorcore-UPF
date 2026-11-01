package pfcpserver

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
)

// TestSessionEstablishment_QFIOnQERAndPDI (Stage G Phase 15, N4) proves
// QFI round-trips through a real, live PFCP Session Establishment on both
// sides TS 29.244 defines it for: the QER (downlink QoS flow marking,
// Table 7.5.2.5-1) and the PDI (uplink QoS flow matching, Table
// 7.5.2.2-2) — not a unit test of internal/pfcp/ie.QFIValue in isolation.
// This is inert in the running system today (no N1/N2 front-end drives
// it — see internal/pfcp/ie/n4.go's package doc comment); this test
// proves the PFCP/session-model layer itself is genuinely ready for
// whichever future phase adds that front-end.
func TestSessionEstablishment_QFIOnQERAndPDI(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.2")
	uplinkPDRWithQFI := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose(), ie.NewQFI(9)),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1), ie.NewQERID(7))
	pdrs := []*ie.IE{uplinkPDRWithQFI, downlinkPDR(ueIP)}
	qers := []*ie.IE{ie.NewCreateQER(ie.NewQERID(7),
		ie.NewGateStatus(ie.GateStatus{UL: ie.GateOpen, DL: ie.GateOpen}), ie.NewQFI(9))}

	resp := establishWithQERs(t, h, 0xC0FFEE, pdrs,
		[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223344, netip.MustParseAddr("127.0.0.9"))}, qers)

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()
	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok {
		t.Fatalf("no server-side session for UP-SEID %d", upFSEID.SEID)
	}

	qer := sess.QERs[7]
	if qer == nil {
		t.Fatal("QER ID 7 not found")
	}
	if !qer.HasQFI || qer.QFI != 9 {
		t.Errorf("qer.QFI = %d HasQFI=%v, want 9 true", qer.QFI, qer.HasQFI)
	}

	pdr1 := sess.PDRs[1]
	if pdr1 == nil {
		t.Fatal("PDR 1 not found")
	}
	if !pdr1.HasQFI || pdr1.QFI != 9 {
		t.Errorf("pdr1.QFI = %d HasQFI=%v, want 9 true", pdr1.QFI, pdr1.HasQFI)
	}
}

// TestSessionEstablishment_NoQFIWhenAbsent proves the C-conditionality
// holds the other way too: a Create QER/PDI with no QFI child IE at all
// (this project's existing 4G/Sxb sessions, unmodified) must not
// spuriously report HasQFI.
func TestSessionEstablishment_NoQFIWhenAbsent(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	ueIP := netip.MustParseAddr("10.45.0.3")
	pdrs := []*ie.IE{
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
			ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1), ie.NewQERID(7)),
		downlinkPDR(ueIP),
	}
	resp := establishWithQERs(t, h, 0xC0FFEF, pdrs,
		[]*ie.IE{uplinkFAR(), downlinkFARWithOHC(0x11223345, netip.MustParseAddr("127.0.0.9"))},
		[]*ie.IE{qerWithMBR(7, 1000, 2000)})

	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()
	sess, _ := h.srv.Session(upFSEID.SEID)

	if sess.QERs[7].HasQFI {
		t.Error("QER.HasQFI = true for a Create QER with no QFI child IE, want false")
	}
	if sess.PDRs[1].HasQFI {
		t.Error("PDR.HasQFI = true for a PDI with no QFI child IE, want false")
	}
}
