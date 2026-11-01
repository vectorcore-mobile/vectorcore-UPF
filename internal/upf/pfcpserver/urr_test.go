package pfcpserver

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
)

// fakeStatsReader is a StatsReader double holding a byte count per counter
// ID, simulating a dataplane that has forwarded known traffic per PDR.
type fakeStatsReader struct {
	mu    sync.Mutex
	bytes map[uint32]uint64
}

func newFakeStats() *fakeStatsReader { return &fakeStatsReader{bytes: map[uint32]uint64{}} }

func (f *fakeStatsReader) set(counterID uint32, n uint64) {
	f.mu.Lock()
	f.bytes[counterID] = n
	f.mu.Unlock()
}

func (f *fakeStatsReader) ReadStats(id uint32) (packets, bytes uint64, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.bytes[id]
	return 1, n, ok
}

// testCounterID stands in for bpf.Compiler.CounterID: a fixed, collision-
// free mapping for the small (UP-SEID, PDR ID) values these tests use.
func testCounterID(upSEID uint64, pdrID uint16) uint32 {
	return uint32(upSEID)<<16 | uint32(pdrID)
}

// recordingCompiler is a DataplaneCompiler double recording UpdateSession
// snapshots, so tests can see what the dataplane was told.
type recordingCompiler struct {
	mu      sync.Mutex
	updates []*Session
}

func (r *recordingCompiler) InstallSession(*Session) error { return nil }
func (r *recordingCompiler) RemoveSession(*Session) error  { return nil }
func (r *recordingCompiler) UpdateSession(s *Session) error {
	r.mu.Lock()
	r.updates = append(r.updates, s)
	r.mu.Unlock()
	return nil
}

func (r *recordingCompiler) last() *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.updates) == 0 {
		return nil
	}
	return r.updates[len(r.updates)-1]
}

// fakeCP is a minimal PFCP "CP function" peer that answers Session Report
// Request with an accepted Session Report Response.
type fakeCP struct {
	mu       sync.Mutex
	received []*message.SessionReportRequest
}

func (f *fakeCP) Handle(conn *transport.Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
	req, err := message.ParseSessionReportRequest(raw)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.received = append(f.received, req)
	f.mu.Unlock()
	resp, err := message.MarshalSessionReportResponse(hdr.SequenceNumber, hdr.SEID, ie.CauseRequestAccepted)
	if err != nil {
		return
	}
	_ = conn.Reply(addr, resp)
}

func (f *fakeCP) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.received)
}

// urrFixture is a Server with a live UDP Conn, a fake CP peer, a fake
// stats reader and a recording compiler, holding one session (UP-SEID 1)
// whose uplink PDR 1 (Access) and downlink PDR 2 (Core) both use URR 1.
type urrFixture struct {
	srv   *Server
	cp    *fakeCP
	stats *fakeStatsReader
	comp  *recordingCompiler
	sess  *Session
}

func newURRFixture(t *testing.T, urr *URR) *urrFixture {
	t.Helper()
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
	go func() { _ = upfConn.Serve(ctx) }()
	go func() { _ = cpConn.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = upfConn.Close(); _ = cpConn.Close() })
	time.Sleep(20 * time.Millisecond)

	stats := newFakeStats()
	srv.SetStatsReader(stats, testCounterID)
	comp := &recordingCompiler{}
	srv.SetCompiler(comp)
	urr.ID = 1
	if urr.LastReportAt.IsZero() {
		urr.LastReportAt = time.Now().Add(-time.Minute)
	}
	sess := &Session{
		UPSEID: 1, CPSEID: 0xC0FFEE,
		CPPFCPReportAddr: cpConn.LocalAddr().(*net.UDPAddr),
		PDRs: map[uint16]*PDR{
			1: {ID: 1, SourceInterface: ie.InterfaceAccess, URRID: 1},
			2: {ID: 2, SourceInterface: ie.InterfaceCore, URRID: 1},
		},
		FARs: map[uint32]*FAR{}, QERs: map[uint32]*QER{},
		URRs: map[uint32]*URR{1: urr},
	}
	srv.mu.Lock()
	srv.sessions[sess.UPSEID] = sess
	srv.mu.Unlock()
	return &urrFixture{srv: srv, cp: cp, stats: stats, comp: comp, sess: sess}
}

// setUsage sets the cumulative uplink/downlink counters of the fixture's
// session.
func (f *urrFixture) setUsage(ul, dl uint64) {
	f.stats.set(testCounterID(1, 1), ul)
	f.stats.set(testCounterID(1, 2), dl)
}

func (f *urrFixture) poll(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	f.srv.PollURRs(ctx)
}

func (f *urrFixture) urr() URR {
	f.srv.mu.Lock()
	defer f.srv.mu.Unlock()
	return *f.sess.URRs[1]
}

// reportFields decodes the children of a received usage report.
type reportFields struct {
	trigger    ie.UsageReportTrigger
	seqn       uint32
	vol        ie.Volume
	start, end time.Time
}

func decodeReport(t *testing.T, ur *ie.IE) reportFields {
	t.Helper()
	children, err := ur.Children()
	if err != nil {
		t.Fatalf("Usage Report Children: %v", err)
	}
	var r reportFields
	must := func(typ uint16) *ie.IE {
		x := ie.Find(children, typ)
		if x == nil {
			t.Fatalf("Usage Report missing IE type %d", typ)
		}
		return x
	}
	if r.trigger, err = must(ie.TypeUsageReportTrigger).UsageReportTriggerValue(); err != nil {
		t.Fatalf("trigger: %v", err)
	}
	if r.seqn, err = must(ie.TypeURSEQN).URSEQNValue(); err != nil {
		t.Fatalf("UR-SEQN: %v", err)
	}
	if r.vol, err = must(ie.TypeVolumeMeasurement).VolumeMeasurementValue(); err != nil {
		t.Fatalf("Volume Measurement: %v", err)
	}
	// Table 7.5.8.3-1/7.5.7.2-1: Start Time and End Time "shall be
	// present" for volume/termination triggers.
	if r.start, err = must(ie.TypeStartTime).StartTimeValue(); err != nil {
		t.Fatalf("Start Time: %v", err)
	}
	if r.end, err = must(ie.TypeEndTime).EndTimeValue(); err != nil {
		t.Fatalf("End Time: %v", err)
	}
	return r
}

// TestPollURRs_ThresholdReportAndQuotaStop: with Volume Threshold ==
// Volume Quota (what internal/smf/dataplane provisions), crossing it
// sends one VOLTH usage report carrying the uplink/downlink/total counters
// and Start/End Time, resets the measurement, and stops forwarding
// (QuotaExhausted, pushed to the dataplane compiler).
func TestPollURRs_ThresholdReportAndQuotaStop(t *testing.T) {
	f := newURRFixture(t, &URR{
		HasThreshold: true, Threshold: ie.Volume{HasTotal: true, Total: 1000},
		HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 1000},
	})
	f.setUsage(400, 700)
	f.poll(t)

	if f.cp.count() != 1 {
		t.Fatalf("Session Report Requests = %d, want 1", f.cp.count())
	}
	got := f.cp.received[0]
	if got.SEID != 0xC0FFEE || len(got.UsageReports) != 1 {
		t.Fatalf("report SEID=%#x reports=%d, want 0xC0FFEE/1", got.SEID, len(got.UsageReports))
	}
	r := decodeReport(t, got.UsageReports[0])
	if !r.trigger.VolumeThreshold || r.trigger.VolumeQuota {
		t.Fatalf("trigger = %+v, want VOLTH only (§5.2.2.2.1: with a threshold provisioned, no separate quota report)", r.trigger)
	}
	want := ie.Volume{HasTotal: true, Total: 1100, HasUL: true, UL: 400, HasDL: true, DL: 700}
	if r.vol != want || r.seqn != 0 {
		t.Fatalf("volume=%+v seqn=%d, want %+v / 0", r.vol, r.seqn, want)
	}
	if !r.end.After(r.start) {
		t.Fatalf("End Time %v not after Start Time %v", r.end, r.start)
	}

	u := f.urr()
	if !u.QuotaExhausted {
		t.Fatal("QuotaExhausted = false after reaching the quota — forwarding must stop (§5.2.2.2.1)")
	}
	if u.ReportBaselineUL != 400 || u.ReportBaselineDL != 700 || u.NextURSEQN != 1 {
		t.Fatalf("after report: baseline UL/DL=%d/%d NextURSEQN=%d, want 400/700/1 (§5.2.2.3.1 reset)", u.ReportBaselineUL, u.ReportBaselineDL, u.NextURSEQN)
	}
	if snap := f.comp.last(); snap == nil || !snap.URRs[1].QuotaExhausted {
		t.Fatal("dataplane compiler was not given the exhausted URR")
	}

	f.poll(t)
	if f.cp.count() != 1 {
		t.Fatalf("Session Report Requests after a second poll = %d, want still 1", f.cp.count())
	}
}

// TestPollURRs_QuotaWithoutThresholdReportsVOLQU: §5.2.2.2.1 — "the Volume
// Quota IE, to request the UP function to stop forwarding packets ... and,
// if no Volume Threshold is provisioned, to also generate a usage report".
func TestPollURRs_QuotaWithoutThresholdReportsVOLQU(t *testing.T) {
	f := newURRFixture(t, &URR{HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 500}})
	f.setUsage(250, 250)
	f.poll(t)
	if f.cp.count() != 1 {
		t.Fatalf("Session Report Requests = %d, want 1", f.cp.count())
	}
	if r := decodeReport(t, f.cp.received[0].UsageReports[0]); !r.trigger.VolumeQuota || r.trigger.VolumeThreshold {
		t.Fatalf("trigger = %+v, want VOLQU only", r.trigger)
	}
	if !f.urr().QuotaExhausted {
		t.Fatal("QuotaExhausted = false")
	}
}

// TestPollURRs_AnnexC_ThresholdThenSilentQuotaStop replays TS 29.244
// Annex C.2.1.1 steps 2-3: threshold 90, quota 100. Reaching 90 sends a
// VOLTH report and traffic continues; reaching the quota (10 more) stops
// forwarding "without sending a new usage report" (§5.2.2.2.1).
func TestPollURRs_AnnexC_ThresholdThenSilentQuotaStop(t *testing.T) {
	f := newURRFixture(t, &URR{
		HasThreshold: true, Threshold: ie.Volume{HasTotal: true, Total: 90},
		HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 100},
	})
	f.setUsage(45, 50) // 95: past the threshold, under the quota
	f.poll(t)
	if f.cp.count() != 1 || f.urr().QuotaExhausted {
		t.Fatalf("at 95: reports=%d exhausted=%v, want 1/false", f.cp.count(), f.urr().QuotaExhausted)
	}
	f.setUsage(50, 50) // 100: quota reached, only 5 since the last report
	f.poll(t)
	if f.cp.count() != 1 {
		t.Fatalf("at 100: reports=%d, want still 1 — quota stop is silent when a threshold is provisioned", f.cp.count())
	}
	if !f.urr().QuotaExhausted {
		t.Fatal("at 100: QuotaExhausted = false, want true")
	}
}

func TestPollURRs_BelowThresholdSendsNothing(t *testing.T) {
	f := newURRFixture(t, &URR{
		HasThreshold: true, Threshold: ie.Volume{HasTotal: true, Total: 1_000_000},
		HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 1_000_000},
	})
	f.setUsage(1000, 1000)
	f.poll(t)
	if f.cp.count() != 0 || f.urr().QuotaExhausted {
		t.Fatalf("reports=%d exhausted=%v, want 0/false", f.cp.count(), f.urr().QuotaExhausted)
	}
}

// TestPollURRs_NilDependenciesNoop proves the "nil dependency = inert
// feature" contract (StatsReader/conn unset).
func TestPollURRs_NilDependenciesNoop(t *testing.T) {
	srv := New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	sess := &Session{
		UPSEID: 1, CPSEID: 1,
		PDRs: map[uint16]*PDR{1: {ID: 1, URRID: 1}},
		FARs: map[uint32]*FAR{}, QERs: map[uint32]*QER{},
		URRs: map[uint32]*URR{1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 1}}},
	}
	srv.mu.Lock()
	srv.sessions[sess.UPSEID] = sess
	srv.mu.Unlock()
	srv.PollURRs(context.Background()) // must not panic
	srv.mu.Lock()
	exhausted := sess.URRs[1].QuotaExhausted
	srv.mu.Unlock()
	if exhausted {
		t.Fatal("QuotaExhausted set with no stats reader installed")
	}
}
