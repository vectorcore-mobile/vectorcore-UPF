package gtpc_test

import (
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/diamtest"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"

	"vectorcore-upf/internal/diameter/peer"
	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/gy"
	"vectorcore-upf/internal/smf/session"
)

// Gy wire constants for the fake OCS (RFC 4006: Diameter Credit-Control
// Application-Id 4, Credit-Control command code 272; CC-Request-Type
// INITIAL 1 / UPDATE 2 / TERMINATION 3) — the gy package keeps its own
// copies unexported.
const (
	gyAppID      = 4
	gyCmdCode    = 272
	ccrInitial   = 1
	ccrUpdate    = 2
	ccrTerminate = 3
)

// ccr is one Credit-Control-Request the fake OCS received.
type ccr struct {
	reqType int32
	number  uint32
	used    uint64 // MSCC / Used-Service-Unit / CC-Total-Octets, if present
}

// fakeOCS answers CCR-I with a grant, CCR-U per updateAnswer, and CCR-T
// with success, recording every request.
type fakeOCS struct {
	ts *diamtest.Server
	// updateAnswer is the CCA-U: a Result-Code and grant, or noReply to
	// leave the CCR-U unanswered (OCS unreachable).
	mu           sync.Mutex
	updateResult uint32
	updateGrant  uint64
	noReply      bool
	received     []ccr
}

func newFakeOCS(t *testing.T) *fakeOCS {
	t.Helper()
	mux := sm.New(&sm.Settings{OriginHost: "ocs.test", OriginRealm: "test", ProductName: "fake-ocs"})
	f := &fakeOCS{updateResult: 2001, updateGrant: 5000}
	mux.HandleIdx(diam.CommandIndex{AppID: gyAppID, Code: gyCmdCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		var r ccr
		if a, err := m.FindAVP(avp.CCRequestType, 0); err == nil {
			r.reqType = int32(a.Data.(datatype.Enumerated))
		}
		if a, err := m.FindAVP(avp.CCRequestNumber, 0); err == nil {
			r.number = uint32(a.Data.(datatype.Unsigned32))
		}
		if as, err := m.FindAVPsWithPath([]interface{}{avp.MultipleServicesCreditControl, avp.UsedServiceUnit, avp.CCTotalOctets}, 0); err == nil && len(as) > 0 {
			r.used = uint64(as[0].Data.(datatype.Unsigned64))
		}
		f.mu.Lock()
		f.received = append(f.received, r)
		result, grant, silent := uint32(2001), uint64(1_000_000), false
		switch r.reqType {
		case ccrUpdate:
			result, grant, silent = f.updateResult, f.updateGrant, f.noReply
		case ccrTerminate:
			grant = 0
		}
		f.mu.Unlock()
		if silent {
			return
		}
		a := m.Answer(result)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(r.reqType))
		a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(r.number))
		if result == 2001 && grant > 0 {
			a.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.GrantedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(grant)),
				}}),
			}})
		}
		_, _ = a.WriteTo(c)
	}))
	f.ts = diamtest.NewServer(mux, dict.Default)
	t.Cleanup(f.ts.Close)
	return f
}

func (f *fakeOCS) requests() []ccr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ccr(nil), f.received...)
}

func (f *fakeOCS) set(fn func(*fakeOCS)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

// newGyClient connects a real gy.Client to ocs through a real
// peer.Manager and waits until the peer is Ready.
func newGyClient(t *testing.T, ocs *fakeOCS) *gy.Client {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test", ProductName: "vectorcore-smf-test",
		RetryDelay: 50 * time.Millisecond,
		Peers:      []peer.PeerConfig{{Name: "ocs", Address: ocs.ts.Addr}},
	}, log)
	c, err := gy.New(peers, gy.Config{OriginHost: "smf.test", OriginRealm: "test", DestinationRealm: "test", RequestTimeoutSeconds: 1}, log)
	if err != nil {
		t.Fatalf("gy.New: %v", err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for !peers.HasReadyPeer(gyAppID) {
		if time.Now().After(deadline) {
			t.Fatal("Gy peer never became Ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return c
}

// chargingFixture is a live handler with a charging-enabled APN whose
// local quota is 2000 bytes, plus the attached session.
type chargingFixture struct {
	s    *testServer
	stub *dataplane.StubProvisioner
	sess *session.Session
	teid uint32
}

func newChargingFixture(t *testing.T, gyClient *gy.Client, fallback string) *chargingFixture {
	t.Helper()
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet", ChargingEnabled: true, InitialVolumeQuotaBytes: 2000}}, stub)
	if gyClient != nil {
		s.handler.SetGyClient(gyClient, fallback)
	}
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(1, "001010000000001", "internet", ie.PDNTypeIPv4, 0xAAAA0001, ie.IFTypeS5S8CSGW)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Create Session cause = %d", cause)
	}
	teid := smfControlTEID(t, ies)
	sess, ok := s.handler.Sessions().GetByTEID(teid)
	if !ok || sess.UPFProvisioned.CPSEID == 0 {
		t.Fatalf("session = %+v,%v, want one with a CP-SEID", sess, ok)
	}
	return &chargingFixture{s: s, stub: stub, sess: sess, teid: teid}
}

// report delivers one PFCP usage report of usedBytes for URR 1, as
// pfcpclient would.
func (f *chargingFixture) report(usedBytes uint64) {
	f.s.handler.HandleUsageReports(f.sess.UPFProvisioned.CPSEID, []*pfcpie.IE{pfcpie.NewUsageReport(
		pfcpie.NewURRID(1), pfcpie.NewURSEQN(0),
		pfcpie.NewUsageReportTrigger(pfcpie.UsageReportTrigger{VolumeThreshold: true}),
		pfcpie.NewVolumeMeasurement(pfcpie.Volume{HasTotal: true, Total: usedBytes}),
	)})
}

func (f *chargingFixture) delete(t *testing.T) {
	t.Helper()
	raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: f.teid, SequenceNumber: 9}, nil)
	if cause, _ := acceptedCause(t, f.s.sendRecvRaw(t, raw)); cause != ie.CauseRequestAccepted {
		t.Fatalf("Delete Session cause = %d", cause)
	}
}

// TestGy_UsageReportsAndFinalUsage covers audit C-3 and H-8 end to end:
//   - CCR-U reports each usage report's volume (usage since the previous
//     report) and the OCS grant is re-armed on the UPF;
//   - CC-Request-Numbers run 0 (CCR-I), 1, 2 (CCR-U), 3 (CCR-T) — before
//     the fix the first CCR-U reused CCR-I's 0;
//   - CCR-T reports the UPF's final usage from the Session Deletion
//     Response, not the last CCR-U's already-reported amount.
func TestGy_UsageReportsAndFinalUsage(t *testing.T) {
	ocs := newFakeOCS(t)
	f := newChargingFixture(t, newGyClient(t, ocs), "reject")

	f.report(1200)
	f.report(800)
	f.stub.SetFinalUsage(dataplane.Usage{HasVolume: true, TotalBytes: 77})
	f.delete(t)

	// Audit M-4: the CCR-T follows the Delete Session Response.
	waitFor(t, "the CCR-T", func() bool { return len(ocs.requests()) == 4 })
	got := ocs.requests()
	want := []ccr{
		{reqType: ccrInitial, number: 0},
		{reqType: ccrUpdate, number: 1, used: 1200},
		{reqType: ccrUpdate, number: 2, used: 800},
		{reqType: ccrTerminate, number: 3, used: 77},
	}
	if len(got) != len(want) {
		t.Fatalf("OCS received %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("CCR %d = %+v, want %+v (all: %+v)", i, got[i], want[i], got)
		}
	}
	renewals := f.stub.Renewals()
	if len(renewals) != 2 || renewals[0].QuotaBytes != 5000 || renewals[0].URRID != 1 || renewals[0].SEID != f.sess.UPFProvisioned.SEID {
		t.Fatalf("renewals = %+v, want two renewals of URR 1 with the OCS's 5000-byte grant", renewals)
	}
}

// TestGy_DeniedQuotaNotRenewed: a CCA-U that grants nothing (here 4012
// DIAMETER_CREDIT_LIMIT_REACHED) never re-arms the URR, so the UPF's quota
// stop stays in force — TS 29.244 Annex C.2.1.1 step 10. Since audit C-4
// the PDN connection is then also released (the default termination
// action, see TestFinalUnit_DeniedCCAU).
func TestGy_DeniedQuotaNotRenewed(t *testing.T) {
	ocs := newFakeOCS(t)
	ocs.set(func(o *fakeOCS) { o.updateResult = 4012 })
	f := newChargingFixture(t, newGyClient(t, ocs), "static")
	f.report(1500)
	if r := f.stub.Renewals(); len(r) != 0 {
		t.Fatalf("renewals = %+v, want none after a 4012 CCA-U", r)
	}
}

// TestGy_OCSUnreachableFollowsFallback: an unanswered CCR-U re-arms the
// APN's local quota with gy.fallback "static" and leaves traffic stopped
// with "reject".
func TestGy_OCSUnreachableFollowsFallback(t *testing.T) {
	for _, c := range []struct {
		fallback     string
		wantRenewals int
	}{{"static", 1}, {"reject", 0}} {
		t.Run(c.fallback, func(t *testing.T) {
			ocs := newFakeOCS(t)
			ocs.set(func(o *fakeOCS) { o.noReply = true })
			f := newChargingFixture(t, newGyClient(t, ocs), c.fallback)
			f.report(1500)
			r := f.stub.Renewals()
			if len(r) != c.wantRenewals || (len(r) == 1 && r[0].QuotaBytes != 2000) {
				t.Fatalf("renewals = %+v, want %d (local quota 2000)", r, c.wantRenewals)
			}
		})
	}
}

// TestNoGy_LocalQuotaIsReportingInterval: with no Gy session the APN's
// local quota is re-armed after every report, so it only paces usage
// reporting and never blocks the subscriber (operator decision recorded
// in docs/compliance/charging-usage-reporting-fixes.md).
func TestNoGy_LocalQuotaIsReportingInterval(t *testing.T) {
	f := newChargingFixture(t, nil, "")
	f.report(2000)
	f.report(2000)
	r := f.stub.Renewals()
	if len(r) != 2 || r[0].QuotaBytes != 2000 || r[1].QuotaBytes != 2000 {
		t.Fatalf("renewals = %+v, want the 2000-byte local quota re-armed after each report", r)
	}
}

// TestHandleUsageReports_UnknownCPSEID: reports for a CP-SEID with no
// session are ignored.
func TestHandleUsageReports_UnknownCPSEID(t *testing.T) {
	f := newChargingFixture(t, nil, "")
	f.s.handler.HandleUsageReports(0xDEAD, []*pfcpie.IE{pfcpie.NewUsageReport(pfcpie.NewURRID(1))})
	if r := f.stub.Renewals(); len(r) != 0 {
		t.Fatalf("renewals = %+v, want none", r)
	}
}
