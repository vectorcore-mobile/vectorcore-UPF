package pfcpserver

import (
	"net/netip"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
)

// TestApplyUpdateURR_QuotaMeasuredFromLastReport: TS 29.244 §5.2.2.3.1
// NOTE 1 — "The UP function determines when to send its next usage report
// ... by deducting from the newly provisioned threshold or quota the
// traffic it has forwarded since its last usage report." Last report at
// 1000 bytes, 50 forwarded since: a 100-byte grant re-opens forwarding, a
// 40-byte grant is already used up, and a zero grant stops forwarding
// ("At receiving a new quota with value set to zero, the UP function
// shall ... stop forwarding packets").
func TestApplyUpdateURR_QuotaMeasuredFromLastReport(t *testing.T) {
	for _, c := range []struct {
		quota         uint64
		wantExhausted bool
	}{{100, false}, {40, true}, {0, true}} {
		sess := &Session{URRs: map[uint32]*URR{
			1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 10}, QuotaExhausted: true,
				ReportBaselineUL: 400, ReportBaselineDL: 600},
		}}
		upd := ie.NewUpdateURR(ie.NewURRID(1), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: c.quota}))
		if _, err := applyUpdateURR(sess, upd, 1050, true); err != nil {
			t.Fatalf("quota %d: applyUpdateURR: %v", c.quota, err)
		}
		u := sess.URRs[1]
		if u.Quota.Total != c.quota || u.QuotaBaseline != 1000 || u.QuotaExhausted != c.wantExhausted {
			t.Fatalf("quota %d: got Quota=%d QuotaBaseline=%d exhausted=%v, want %d/1000/%v",
				c.quota, u.Quota.Total, u.QuotaBaseline, u.QuotaExhausted, c.quota, c.wantExhausted)
		}
	}
}

// TestApplyUpdateURR_ThresholdOnly: an Update URR carrying only a Volume
// Threshold changes the threshold and leaves the quota state alone.
func TestApplyUpdateURR_ThresholdOnly(t *testing.T) {
	sess := &Session{URRs: map[uint32]*URR{1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 10}, QuotaExhausted: true, QuotaBaseline: 7}}}
	upd := ie.NewUpdateURR(ie.NewURRID(1), ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: 500}))
	if _, err := applyUpdateURR(sess, upd, 0, false); err != nil {
		t.Fatalf("applyUpdateURR: %v", err)
	}
	u := sess.URRs[1]
	if !u.HasThreshold || u.Threshold.Total != 500 || !u.QuotaExhausted || u.QuotaBaseline != 7 {
		t.Fatalf("got %+v, want threshold 500 and quota state unchanged", u)
	}
}

func TestApplyUpdateURR_UnknownURRID(t *testing.T) {
	sess := &Session{URRs: map[uint32]*URR{}}
	updateURR := ie.NewUpdateURR(ie.NewURRID(99), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 500}))
	if _, err := applyUpdateURR(sess, updateURR, 0, false); err == nil {
		t.Fatalf("applyUpdateURR with unknown URR ID: want error, got nil")
	}
}

// establishWithURR establishes a session (uplink PDR 1 on URR 1, Volume
// Threshold = Quota = quota) over the live harness and returns its UP-SEID.
func establishWithURR(t *testing.T, h *testHarness, quota uint64) uint64 {
	t.Helper()
	pdr := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1), ie.NewURRID(1))
	createURR := ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethodVolume(), ie.NewReportingTriggersVolume(),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: quota}), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: quota}))
	raw, err := message.MarshalSessionEstablishmentRequest(h.client.AllocSeq(), ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1")),
		ie.NewFSEID(1, netip.MustParseAddr("127.0.0.1")), []*ie.IE{pdr}, []*ie.IE{uplinkFAR()}, nil, []*ie.IE{createURR})
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentRequest: %v", err)
	}
	resp, err := message.ParseSessionEstablishmentResponse(h.sendRaw(t, raw))
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentResponse: %v", err)
	}
	f, _ := resp.UPFSEID.FSEIDValue()
	return f.SEID
}

// TestSessionModification_UpdateURR_LiveReopensForwarding is the wire-level
// half of the Gy renewal loop: an exhausted URR plus a live Update URR
// carrying a new grant re-opens forwarding and re-arms the threshold, and
// the dataplane compiler is told.
func TestSessionModification_UpdateURR_LiveReopensForwarding(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	comp := &recordingCompiler{}
	h.srv.SetCompiler(comp)
	upSEID := establishWithURR(t, h, 1000)

	stats := newFakeStats()
	h.srv.SetStatsReader(stats, testCounterID)
	stats.set(testCounterID(upSEID, 1), 1200)
	h.srv.mu.Lock()
	u := h.srv.sessions[upSEID].URRs[1]
	u.QuotaExhausted, u.ReportBaselineUL = true, 1150 // reported at 1150, 50 since
	h.srv.mu.Unlock()

	upd := ie.NewUpdateURR(ie.NewURRID(1),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: 2000}),
		ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 2000}))
	modRaw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upSEID,
		message.SessionModificationRequestParams{UpdateURRs: []*ie.IE{upd}})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	modResp, err := message.ParseSessionModificationResponse(h.sendRaw(t, modRaw))
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	if cause, _ := modResp.Cause.CauseValue(); cause != ie.CauseRequestAccepted {
		t.Fatalf("Update URR cause = %d, want accepted", cause)
	}
	h.srv.mu.Lock()
	got := *h.srv.sessions[upSEID].URRs[1]
	h.srv.mu.Unlock()
	if got.QuotaExhausted || got.Quota.Total != 2000 || got.Threshold.Total != 2000 || got.QuotaBaseline != 1150 {
		t.Fatalf("after grant: %+v, want re-opened, quota/threshold 2000, QuotaBaseline 1150 (last report point)", got)
	}
	if snap := comp.last(); snap == nil || snap.URRs[1].QuotaExhausted {
		t.Fatal("dataplane compiler was not given the re-opened URR")
	}
}

// TestSessionDeletion_FinalUsageReport is the UPF half of audit C-3: TS
// 29.244 §5.2.2.3.1 "At the PFCP session termination, the UP function
// shall indicate to the CP function, in the PFCP Session Deletion
// Response, the resources that have been consumed for each URR ... since
// the last usage report". Last report at 300 bytes, 450 now: the
// type-79 report carries TERMR, the next UR-SEQN and 150 bytes.
func TestSessionDeletion_FinalUsageReport(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	upSEID := establishWithURR(t, h, 1000)
	stats := newFakeStats()
	h.srv.SetStatsReader(stats, testCounterID)
	stats.set(testCounterID(upSEID, 1), 450)
	h.srv.mu.Lock()
	u := h.srv.sessions[upSEID].URRs[1]
	u.ReportBaselineUL, u.NextURSEQN = 300, 4
	h.srv.mu.Unlock()

	raw, err := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upSEID)
	if err != nil {
		t.Fatalf("MarshalSessionDeletionRequest: %v", err)
	}
	resp, err := message.ParseSessionDeletionResponse(h.sendRaw(t, raw))
	if err != nil {
		t.Fatalf("ParseSessionDeletionResponse: %v", err)
	}
	if len(resp.UsageReports) != 1 {
		t.Fatalf("Usage Reports = %d, want 1 (Table 7.5.7.1-1: present when a URR was provisioned)", len(resp.UsageReports))
	}
	r := decodeReport(t, resp.UsageReports[0])
	if !r.trigger.Termination || r.seqn != 4 {
		t.Fatalf("trigger=%+v seqn=%d, want TERMR / 4", r.trigger, r.seqn)
	}
	if want := (ie.Volume{HasTotal: true, Total: 150, HasUL: true, UL: 150, HasDL: true, DL: 0}); r.vol != want {
		t.Fatalf("volume = %+v, want %+v (usage since the last report)", r.vol, want)
	}
}

// TestRemovePDR_KeepsUnreportedUsage (audit M-2): removing a PDR that
// references a URR — the old access leg's uplink PDR after a handover, or
// a dedicated bearer's — must not lose the traffic it carried since the
// last usage report. Last report at 300 uplink bytes, 450 now; PDR 1 is
// removed; the deletion's final report still carries the 150.
func TestRemovePDR_KeepsUnreportedUsage(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	upSEID := establishWithURR(t, h, 1000)
	stats := newFakeStats()
	h.srv.SetStatsReader(stats, testCounterID)
	stats.set(testCounterID(upSEID, 1), 450)
	h.srv.mu.Lock()
	u := h.srv.sessions[upSEID].URRs[1]
	u.ReportBaselineUL, u.NextURSEQN = 300, 4
	h.srv.mu.Unlock()

	modRaw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upSEID, message.SessionModificationRequestParams{
		RemovePDRs: []*ie.IE{ie.NewRemovePDR(ie.NewPDRID(1))},
	})
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	modResp, err := message.ParseSessionModificationResponse(h.sendRaw(t, modRaw))
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	if c, _ := modResp.Cause.CauseValue(); c != ie.CauseRequestAccepted {
		t.Fatalf("Remove PDR cause = %d", c)
	}
	h.srv.mu.Lock()
	retired := h.srv.sessions[upSEID].URRs[1].RetiredUL
	h.srv.mu.Unlock()
	if retired != 450 {
		t.Fatalf("RetiredUL = %d, want 450 (the removed PDR's counter)", retired)
	}

	delRaw, _ := message.MarshalSessionDeletionRequest(h.client.AllocSeq(), upSEID)
	resp, err := message.ParseSessionDeletionResponse(h.sendRaw(t, delRaw))
	if err != nil {
		t.Fatalf("ParseSessionDeletionResponse: %v", err)
	}
	if len(resp.UsageReports) != 1 {
		t.Fatalf("Usage Reports = %d, want 1", len(resp.UsageReports))
	}
	r := decodeReport(t, resp.UsageReports[0])
	if r.vol.UL != 150 || r.vol.Total != 150 {
		t.Fatalf("volume = %+v, want UL 150 / total 150 (the removed PDR's unreported traffic)", r.vol)
	}
}
