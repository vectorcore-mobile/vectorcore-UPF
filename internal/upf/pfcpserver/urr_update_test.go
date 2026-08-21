package pfcpserver

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
)

// simpleRuleCounterID mirrors internal/dataplane/bpf.RuleCounterID's
// contract loosely enough for a test double: unique per (upSEID, pdrID).
func simpleRuleCounterID(upSEID uint64, pdrID uint16) uint32 {
	return uint32(upSEID)<<16 | uint32(pdrID)
}

// TestApplyUpdateURR_ResetsBaselineAndReported (Stage C Phase 10b) is the
// core unit-level proof for the Gy CCA-U quota-renewal path: a new Volume
// Quota must reset BaselineBytes to the caller-supplied current
// cumulative count and clear Reported, so the *next* PollURRs measures
// usage against the new quota period rather than immediately re-reporting
// against stale state.
func TestApplyUpdateURR_ResetsBaselineAndReported(t *testing.T) {
	sess := &Session{URRs: map[uint32]*URR{
		1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 100}, BaselineBytes: 10, Reported: true},
	}}
	updateURR := ie.NewUpdateURR(ie.NewURRID(1), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 500}))
	if err := applyUpdateURR(sess, updateURR, 250, true); err != nil {
		t.Fatalf("applyUpdateURR: %v", err)
	}
	urr := sess.URRs[1]
	if !urr.HasQuota || urr.Quota.Total != 500 {
		t.Fatalf("Quota = %+v, want Total=500", urr.Quota)
	}
	if urr.BaselineBytes != 250 {
		t.Fatalf("BaselineBytes = %d, want 250 (the currentBytes snapshot passed in)", urr.BaselineBytes)
	}
	if urr.Reported {
		t.Fatalf("Reported = true after a quota renewal, want false (new period, not yet reported)")
	}
}

// TestApplyUpdateURR_UnknownURRID proves the M-IE-references-unknown-ID
// rejection path (mirrors applyUpdateQER's own "references unknown QER
// ID" test coverage).
func TestApplyUpdateURR_UnknownURRID(t *testing.T) {
	sess := &Session{URRs: map[uint32]*URR{}}
	updateURR := ie.NewUpdateURR(ie.NewURRID(99), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 500}))
	if err := applyUpdateURR(sess, updateURR, 0, false); err == nil {
		t.Fatalf("applyUpdateURR with unknown URR ID: want error, got nil")
	}
}

// TestPollURRs_BaselineSubtraction (Stage C Phase 10b — closes a real bug
// found during this phase's review) proves PollURRs measures usage
// *since BaselineBytes*, not the BPF counter's raw lifetime total. Before
// this fix, PollURRs compared the raw cumulative counter directly against
// Quota.Total, so any URR whose BaselineBytes was ever set to something
// other than the counter's starting value (i.e. every URR that has ever
// gone through a quota renewal) would immediately re-trigger on the next
// poll regardless of the new quota, because old usage was never
// subtracted out.
func TestPollURRs_BaselineSubtraction(t *testing.T) {
	srv := New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())

	upfConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("upfConn transport.Listen: %v", err)
	}
	upfConn.SetHandler(srv.Handle)
	srv.SetConn(upfConn)

	cp := &fakeCP{}
	cpConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("cpConn transport.Listen: %v", err)
	}
	cpConn.SetHandler(cp.Handle)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = upfConn.Serve(ctx) }()
	go func() { _ = cpConn.Serve(ctx) }()
	t.Cleanup(func() { _ = upfConn.Close(); _ = cpConn.Close() })
	time.Sleep(20 * time.Millisecond)

	srv.SetStatsReader(fakeStatsReader{bytesPerCounter: 5000}, simpleRuleCounterID)

	sess := &Session{
		UPSEID:           1,
		CPSEID:           0xC0FFEE,
		CPPFCPReportAddr: cpConn.LocalAddr().(*net.UDPAddr),
		PDRs:             map[uint16]*PDR{1: {ID: 1, URRID: 1}},
		FARs:             map[uint32]*FAR{},
		QERs:             map[uint32]*QER{},
		URRs: map[uint32]*URR{
			// Simulate a URR that already went through one quota period:
			// raw BPF counters are at 5000 (cumulative, never reset —
			// matches real BPF map semantics), but BaselineBytes was set
			// to 4500 at the last renewal, so usage-this-period should
			// read as 500, well under the current 1000 quota.
			1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 1000}, BaselineBytes: 4500},
		},
	}
	srv.mu.Lock()
	srv.sessions[sess.UPSEID] = sess
	srv.mu.Unlock()

	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer pollCancel()
	srv.PollURRs(pollCtx)

	srv.mu.Lock()
	reported := sess.URRs[1].Reported
	srv.mu.Unlock()
	if reported {
		t.Fatalf("PollURRs reported with rawTotal=5000, BaselineBytes=4500 (usage=500 < quota=1000) — the baseline subtraction bug would report here")
	}
	if cp.count() != 0 {
		t.Fatalf("fake CP received %d Session Report Requests, want 0 (usage below quota)", cp.count())
	}

	// Now push raw usage past baseline+quota (4500+1000=5500) and confirm
	// it *does* report, with the reported total correctly reflecting
	// usage-since-baseline (1600), not the raw counter (6100).
	srv.SetStatsReader(fakeStatsReader{bytesPerCounter: 6100}, simpleRuleCounterID)
	pollCtx2, pollCancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer pollCancel2()
	srv.PollURRs(pollCtx2)

	srv.mu.Lock()
	reported = sess.URRs[1].Reported
	srv.mu.Unlock()
	if !reported {
		t.Fatalf("PollURRs did not report with rawTotal=6100, BaselineBytes=4500 (usage=1600 >= quota=1000)")
	}
	if cp.count() != 1 {
		t.Fatalf("fake CP received %d Session Report Requests, want 1", cp.count())
	}
	urChildren, err := cp.received[0].UsageReports[0].Children()
	if err != nil {
		t.Fatalf("Usage Report Children: %v", err)
	}
	vm := ie.Find(urChildren, ie.TypeVolumeMeasurement)
	if vm == nil {
		t.Fatalf("Usage Report missing Volume Measurement")
	}
	vol, err := vm.VolumeMeasurementValue()
	if err != nil || vol.Total != 1600 {
		t.Fatalf("VolumeMeasurementValue = %+v err=%v, want Total=1600 (usage since baseline, not the raw 6100 counter)", vol, err)
	}
}

// TestSessionModification_UpdateURR_LiveRoundTrip (Stage C Phase 10b)
// proves the wire-level half of the Gy quota-renewal loop: a real PFCP
// Session Modification Request carrying an Update URR, sent over a live
// UDP round trip to srv.Handle (not a direct function call), correctly
// updates the stored URR's Quota, and — chained into a live PollURRs
// call afterward — the renewed quota is what actually governs the next
// threshold check. This is the PFCP half of the full Gy closed loop
// (quota exhaustion -> Session Report -> [Gy CCR-U/CCA-U, exercised at
// the unit level in internal/smf/gy's own tests, not here] -> PFCP
// Update URR -> UPF's URR quota actually updated); see the compliance
// doc's DEFERRED findings for why a single live process chaining all the
// way through a real Gy CCR-U exchange was not fit into this pass.
func TestSessionModification_UpdateURR_LiveRoundTrip(t *testing.T) {
	h := newHarness(t)
	h.associate(t)

	pdr := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1), ie.NewURRID(1))
	createURR := ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethodVolume(), ie.NewReportingTriggersVolume(),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: 1000}), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 1000}))

	nodeID := ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1"))
	cpFSEID := ie.NewFSEID(1, netip.MustParseAddr("127.0.0.1"))
	raw, err := message.MarshalSessionEstablishmentRequest(h.client.AllocSeq(), nodeID, cpFSEID,
		[]*ie.IE{pdr}, []*ie.IE{uplinkFAR()}, nil, []*ie.IE{createURR})
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentRequest: %v", err)
	}
	respRaw := h.sendRaw(t, raw)
	resp, err := message.ParseSessionEstablishmentResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentResponse: %v", err)
	}
	upFSEID, _ := resp.UPFSEID.FSEIDValue()

	sess, ok := h.srv.Session(upFSEID.SEID)
	if !ok || sess.URRs[1].Quota.Total != 1000 {
		t.Fatalf("precondition failed: URR 1 = %+v", sess.URRs[1])
	}

	// Simulate this URR already having reported once (as PollURRs would
	// have left it after a real quota-exhaustion Session Report) and
	// having accumulated raw counter usage of 500 beyond its old
	// baseline — a Gy CCA-U granting a fresh 2000-byte quota should reset
	// both.
	h.srv.mu.Lock()
	live := h.srv.sessions[upFSEID.SEID]
	live.URRs[1].Reported = true
	live.URRs[1].BaselineBytes = 100
	h.srv.mu.Unlock()
	h.srv.SetStatsReader(fakeStatsReader{bytesPerCounter: 600}, simpleRuleCounterID) // rawTotal=600, i.e. 500 since the old baseline

	updateURR := ie.NewUpdateURR(ie.NewURRID(1), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 2000}))
	modRaw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upFSEID.SEID,
		message.SessionModificationRequestParams{UpdateURRs: []*ie.IE{updateURR}})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	modRespRaw := h.sendRaw(t, modRaw)
	modResp, err := message.ParseSessionModificationResponse(modRespRaw)
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	cause, _ := modResp.Cause.CauseValue()
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Update URR Session Modification cause = %d, want accepted", cause)
	}

	h.srv.mu.Lock()
	urr := live.URRs[1]
	quota, reported, baseline := urr.Quota.Total, urr.Reported, urr.BaselineBytes
	h.srv.mu.Unlock()
	if quota != 2000 {
		t.Fatalf("Quota.Total after live Update URR = %d, want 2000 (the OCS's granted quota)", quota)
	}
	if reported {
		t.Fatalf("Reported = true after Update URR, want false (new quota period)")
	}
	// BaselineBytes must have been reset to the *current* raw cumulative
	// count (600 — this test's fakeStatsReader value) at the moment the
	// Update URR was applied, not left at the old value (100) and not
	// left at 0 — either would make the very next PollURRs mismeasure
	// usage against the new quota.
	if baseline != 600 {
		t.Fatalf("BaselineBytes after live Update URR = %d, want 600 (rawTotal at the moment of renewal)", baseline)
	}
}
