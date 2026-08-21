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

// fakeStatsReader is a StatsReader double returning a fixed byte count for
// every counter ID, simulating a dataplane that has forwarded a known
// amount of traffic.
type fakeStatsReader struct{ bytesPerCounter uint64 }

func (f fakeStatsReader) ReadStats(uint32) (packets, bytes uint64, ok bool) {
	return 1, f.bytesPerCounter, true
}

// fakeCP is a minimal PFCP "CP function" peer that only answers Session
// Report Request with an accepted Session Report Response — enough to
// prove PollURRs's outbound send/receive round trip without needing a
// full SMF.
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

// TestPollURRs_QuotaExhaustedSendsSessionReportRequest is the core
// end-to-end proof for Stage C Phase 10's UPF-side usage reporting: a
// session with a Volume-Quota URR, a StatsReader reporting usage at/above
// that quota, PollURRs must send a real Session Report Request to the
// stored CP address and receive an accepted Session Report Response.
func TestPollURRs_QuotaExhaustedSendsSessionReportRequest(t *testing.T) {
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

	srv.SetStatsReader(fakeStatsReader{bytesPerCounter: 60_000_000}, func(upSEID uint64, pdrID uint16) uint32 {
		return uint32(upSEID)<<16 | uint32(pdrID)
	})

	sess := &Session{
		UPSEID:           1,
		CPSEID:           0xC0FFEE,
		CPPFCPReportAddr: cpConn.LocalAddr().(*net.UDPAddr),
		PDRs: map[uint16]*PDR{
			1: {ID: 1, URRID: 1},
			2: {ID: 2, URRID: 1},
		},
		FARs: map[uint32]*FAR{},
		QERs: map[uint32]*QER{},
		URRs: map[uint32]*URR{
			1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 100_000_000}},
		},
	}
	srv.mu.Lock()
	srv.sessions[sess.UPSEID] = sess
	srv.mu.Unlock()

	// Two PDRs at 60,000,000 bytes each (fakeStatsReader ignores counter
	// ID) sum to 120,000,000 >= the 100,000,000 quota — should trigger.
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer pollCancel()
	srv.PollURRs(pollCtx)

	if cp.count() != 1 {
		t.Fatalf("fake CP received %d Session Report Requests, want 1", cp.count())
	}
	got := cp.received[0]
	if got.SEID != 0xC0FFEE {
		t.Fatalf("Session Report Request SEID = %d, want 0xC0FFEE (sess.CPSEID)", got.SEID)
	}
	if len(got.UsageReports) != 1 {
		t.Fatalf("UsageReports = %d, want 1", len(got.UsageReports))
	}
	urChildren, err := got.UsageReports[0].Children()
	if err != nil {
		t.Fatalf("Usage Report Children: %v", err)
	}
	vm := ie.Find(urChildren, ie.TypeVolumeMeasurement)
	if vm == nil {
		t.Fatalf("Usage Report missing Volume Measurement")
	}
	vol, err := vm.VolumeMeasurementValue()
	if err != nil || vol.Total != 120_000_000 {
		t.Fatalf("VolumeMeasurementValue = %+v err=%v, want Total=120000000", vol, err)
	}

	srv.mu.Lock()
	reported := sess.URRs[1].Reported
	srv.mu.Unlock()
	if !reported {
		t.Fatalf("sess.URRs[1].Reported = false after a successful report, want true")
	}

	// A second poll must not send a duplicate report for the same quota
	// period (Reported guards it).
	srv.PollURRs(pollCtx)
	if cp.count() != 1 {
		t.Fatalf("fake CP received %d Session Report Requests after a second poll, want still 1 (no duplicate report)", cp.count())
	}
}

// TestPollURRs_BelowQuotaSendsNothing proves PollURRs doesn't fire early.
func TestPollURRs_BelowQuotaSendsNothing(t *testing.T) {
	srv := New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upfConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("transport.Listen: %v", err)
	}
	upfConn.SetHandler(srv.Handle)
	srv.SetConn(upfConn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = upfConn.Serve(ctx) }()
	t.Cleanup(func() { _ = upfConn.Close() })
	time.Sleep(20 * time.Millisecond)

	srv.SetStatsReader(fakeStatsReader{bytesPerCounter: 1000}, func(upSEID uint64, pdrID uint16) uint32 { return 0 })
	sess := &Session{
		UPSEID: 1, CPSEID: 1,
		CPPFCPReportAddr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1},
		PDRs:             map[uint16]*PDR{1: {ID: 1, URRID: 1}},
		FARs:             map[uint32]*FAR{}, QERs: map[uint32]*QER{},
		URRs: map[uint32]*URR{1: {ID: 1, HasQuota: true, Quota: ie.Volume{HasTotal: true, Total: 100_000_000}}},
	}
	srv.mu.Lock()
	srv.sessions[sess.UPSEID] = sess
	srv.mu.Unlock()

	srv.PollURRs(context.Background())

	srv.mu.Lock()
	reported := sess.URRs[1].Reported
	srv.mu.Unlock()
	if reported {
		t.Fatalf("sess.URRs[1].Reported = true with usage (1000) far below quota (100000000), want false")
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
	// No SetStatsReader/SetConn called — must not panic, must not mark Reported.
	srv.PollURRs(context.Background())
	srv.mu.Lock()
	reported := sess.URRs[1].Reported
	srv.mu.Unlock()
	if reported {
		t.Fatalf("PollURRs with no StatsReader/conn set Reported=true, want false (inert)")
	}
}
