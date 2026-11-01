package gtpc_test

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/diamtest"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/ipfilter"
	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/gy"
)

// Audit C-4 end to end: the SMF's handling of the OCS's
// Final-Unit-Indication (RFC 4006 §5.6, TS 32.299 §6.5.3) against a fake
// OCS, the stub UPF provisioner and a fake access peer.

// fuiAnswer is one scripted CCA.
type fuiAnswer struct {
	result   uint32
	grant    uint64 // 0: no Granted-Service-Unit
	action   int32  // -1: no Final-Unit-Indication
	rules    []string
	redirect string // URL; "" none
	validity uint32
	delay    time.Duration
}

var plainGrant = fuiAnswer{result: 2001, grant: 5000, action: -1}

// fuiCCR is one CCR the scripted OCS received.
type fuiCCR struct {
	reqType      int32
	used         uint64
	hasUsed      bool
	hasRequested bool
}

// scriptedOCS answers CCR-I and each CCR-U from a script (the last entry
// repeats), CCR-T with success.
type scriptedOCS struct {
	ts      *diamtest.Server
	mu      sync.Mutex
	writeMu sync.Mutex
	// terminateDelay delays the CCR-T answer (audit M-4 tests).
	terminateDelay time.Duration
	initial        fuiAnswer
	updates        []fuiAnswer
	received       []fuiCCR
}

func newScriptedOCS(t *testing.T, initial fuiAnswer, updates ...fuiAnswer) *scriptedOCS {
	t.Helper()
	o := &scriptedOCS{initial: initial, updates: updates}
	mux := sm.New(&sm.Settings{OriginHost: "ocs.test", OriginRealm: "test", ProductName: "fake-ocs"})
	mux.HandleIdx(diam.CommandIndex{AppID: gyAppID, Code: gyCmdCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		var r fuiCCR
		if a, err := m.FindAVP(avp.CCRequestType, 0); err == nil {
			r.reqType = int32(a.Data.(datatype.Enumerated))
		}
		if as, err := m.FindAVPsWithPath([]interface{}{avp.MultipleServicesCreditControl, avp.UsedServiceUnit, avp.CCTotalOctets}, 0); err == nil && len(as) > 0 {
			r.used, r.hasUsed = uint64(as[0].Data.(datatype.Unsigned64)), true
		}
		if as, err := m.FindAVPsWithPath([]interface{}{avp.MultipleServicesCreditControl, avp.RequestedServiceUnit}, 0); err == nil && len(as) > 0 {
			r.hasRequested = true
		}
		o.mu.Lock()
		o.received = append(o.received, r)
		ans := fuiAnswer{result: 2001, action: -1, delay: o.terminateDelay}
		switch r.reqType {
		case ccrInitial:
			ans = o.initial
		case ccrUpdate:
			if len(o.updates) > 0 {
				ans = o.updates[0]
				if len(o.updates) > 1 {
					o.updates = o.updates[1:]
				}
			}
		}
		o.mu.Unlock()
		if ans.delay > 0 {
			// Answer later without holding up the connection's other
			// requests, as a real OCS would.
			go func() {
				time.Sleep(ans.delay)
				o.answer(c, m, r, ans)
			}()
			return
		}
		o.answer(c, m, r, ans)
	}))
	o.ts = diamtest.NewServer(mux, dict.Default)
	t.Cleanup(o.ts.Close)
	return o
}

func (o *scriptedOCS) answer(c diam.Conn, m *diam.Message, r fuiCCR, ans fuiAnswer) {
	{
		a := m.Answer(ans.result)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(r.reqType))
		a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
		var mscc []*diam.AVP
		if ans.grant > 0 {
			mscc = append(mscc, diam.NewAVP(avp.GrantedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(ans.grant))}}))
		}
		if ans.validity > 0 {
			mscc = append(mscc, diam.NewAVP(avp.ValidityTime, avp.Mbit, 0, datatype.Unsigned32(ans.validity)))
		}
		if ans.action >= 0 {
			fu := []*diam.AVP{diam.NewAVP(avp.FinalUnitAction, avp.Mbit, 0, datatype.Enumerated(ans.action))}
			for _, rule := range ans.rules {
				fu = append(fu, diam.NewAVP(avp.RestrictionFilterRule, avp.Mbit, 0, datatype.IPFilterRule(rule)))
			}
			if ans.redirect != "" {
				fu = append(fu, diam.NewAVP(avp.RedirectServer, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avp.RedirectAddressType, avp.Mbit, 0, datatype.Enumerated(gy.RedirectAddressURL)),
					diam.NewAVP(avp.RedirectServerAddress, avp.Mbit, 0, datatype.UTF8String(ans.redirect)),
				}}))
			}
			mscc = append(mscc, diam.NewAVP(avp.FinalUnitIndication, avp.Mbit, 0, &diam.GroupedAVP{AVP: fu}))
		}
		if len(mscc) > 0 {
			a.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: mscc})
		}
		o.writeMu.Lock()
		_, _ = a.WriteTo(c)
		o.writeMu.Unlock()
	}
}

func (o *scriptedOCS) requests() []fuiCCR {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]fuiCCR(nil), o.received...)
}

// gyClientFor connects a real gy.Client to the scripted OCS.
func gyClientFor(t *testing.T, o *scriptedOCS) *gy.Client {
	return newGyClient(t, &fakeOCS{ts: o.ts})
}

// fuiFixture: an online-charged S5/S8 session from the fake peer at
// oldPeerIP, with an APN allow-list rule for DNS.
type fuiFixture struct {
	s    *testServer
	stub *dataplane.StubProvisioner
	peer *fakeOldPeer
	cp   uint64
}

var apnDNSRules = []string{"permit in 17 from assigned to 198.51.100.53 53", "permit out 17 from 198.51.100.53 53 to assigned"}

func newFUIFixture(t *testing.T, ocs *scriptedOCS, fallback string, s2b bool, setup func(*dataplane.StubProvisioner)) (*fuiFixture, uint8, []*ie.IE) {
	t.Helper()
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	if setup != nil {
		setup(stub)
	}
	var allow []ipfilter.Rule
	for _, r := range apnDNSRules {
		rule, err := ipfilter.Parse(r)
		if err != nil {
			t.Fatal(err)
		}
		allow = append(allow, rule)
	}
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet", ChargingEnabled: true, InitialVolumeQuotaBytes: 2000, FinalUnitAllowFilters: allow}}, stub, s2b, false)
	s.handler.SetGyClient(gyClientFor(t, ocs), fallback)
	s.handler.SetFinalUnitConfig(gtpc.FinalUnitConfig{DefaultValidity: time.Hour})
	peer := newFakeOldPeer(t, false)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, csReq(1, "001010000000777", "internet", oldPeerIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5501, 0x6601, 5, ie.RATTypeEUTRAN, nil)))
	f := &fuiFixture{s: s, stub: stub, peer: peer}
	if cause == ie.CauseRequestAccepted {
		f.cp = onlySession(t, s).UPFProvisioned.CPSEID
	}
	return f, cause, ies
}

func (f *fuiFixture) report(used uint64) {
	f.s.handler.HandleUsageReports(f.cp, []*pfcpie.IE{pfcpie.NewUsageReport(
		pfcpie.NewURRID(1), pfcpie.NewURSEQN(0),
		pfcpie.NewUsageReportTrigger(pfcpie.UsageReportTrigger{VolumeThreshold: true, VolumeQuota: true}),
		pfcpie.NewVolumeMeasurement(pfcpie.Volume{HasTotal: true, Total: used}),
	)})
}

// expectPDNRelease: a Delete Bearer Request to the peer with the LBI and
// no Cause, then the session gone, released on the UPF.
func (f *fuiFixture) expectPDNRelease(t *testing.T) {
	t.Helper()
	raw := f.peer.next(t, 5*time.Second)
	if raw == nil {
		t.Fatal("no Delete Bearer Request")
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil || hdr.MessageType != message.MsgTypeDeleteBearerRequest || hdr.TEID != 0x5501 {
		t.Fatalf("got type %d TEID %#x (%v), want a Delete Bearer Request to 0x5501", hdr.MessageType, hdr.TEID, err)
	}
	if v, _ := ie.FindInstance(ies, ie.TypeEBI, 0).EBIValue(); v != 5 {
		t.Fatalf("LBI %d, want 5", v)
	}
	if ie.FindFirst(ies, ie.TypeCause) != nil {
		t.Fatal("charging release carries a Cause")
	}
	waitFor(t, "the PDN connection to be released", func() bool { return f.s.handler.Sessions().Len() == 0 && f.stub.Releases() == 1 })
}

func waitRequests(t *testing.T, o *scriptedOCS, n int) []fuiCCR {
	t.Helper()
	waitFor(t, "OCS requests", func() bool { return len(o.requests()) >= n })
	return o.requests()
}

// TestFinalUnit_Terminate: the CCR-U ending a TERMINATE final grant
// reports the used units without Requested-Service-Unit (TS 32.299
// §6.5.3), then the PDN connection is released and CCR-T sent.
func TestFinalUnit_Terminate(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant, fuiAnswer{result: 2001, grant: 3000, action: int32(gy.FinalUnitTerminate)}, fuiAnswer{result: 2001, action: -1})
	f, _, _ := newFUIFixture(t, ocs, "reject", false, nil)
	f.report(5000)
	if r := f.stub.Renewals(); len(r) != 1 || r[0].QuotaBytes != 3000 {
		t.Fatalf("renewals %+v, want the 3000-byte final grant", r)
	}
	if n := len(f.stub.CreditChanges()); n != 0 {
		t.Fatalf("%d credit changes: TERMINATE needs no quota action", n)
	}
	f.report(3000)
	f.expectPDNRelease(t)
	got := waitRequests(t, ocs, 4)
	if fin := got[2]; fin.reqType != ccrUpdate || !fin.hasUsed || fin.used != 3000 || fin.hasRequested {
		t.Fatalf("final CCR-U %+v, want USU 3000 and no RSU", fin)
	}
	if got[3].reqType != ccrTerminate {
		t.Fatalf("CCR %+v, want CCR-T after the release", got[3])
	}
}

// TestFinalUnit_RedirectThenNewGrant: a REDIRECT final grant provisions
// the quota-action FAR; when it is used up the allow-list is installed
// and the intermediate interrogation sent (no RSU); at Validity-Time the
// SMF asks again (no USU) and a grant lifts the restriction.
func TestFinalUnit_RedirectThenNewGrant(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant,
		fuiAnswer{result: 2001, grant: 3000, action: int32(gy.FinalUnitRedirect), redirect: "http://192.0.2.80/topup",
			rules: []string{"permit out 6 from 203.0.113.0/24 443 to assigned"}},
		fuiAnswer{result: 2001, action: -1, validity: 1},
		fuiAnswer{result: 2001, grant: 7000, action: -1})
	f, _, _ := newFUIFixture(t, ocs, "reject", false, nil)

	f.report(5000)
	cc := f.stub.CreditChanges()
	if len(cc) != 1 || cc[0].Quota == nil || *cc[0].Quota != 3000 || cc[0].SetQuotaAction == nil || cc[0].QuotaActionExists ||
		cc[0].SetQuotaAction.Redirect == nil || cc[0].SetQuotaAction.Redirect.AddressType != pfcpie.RedirectAddressURL ||
		cc[0].SetQuotaAction.Redirect.Address != "http://192.0.2.80/topup" {
		t.Fatalf("final grant change %+v", cc)
	}

	f.report(3000)
	cc = f.stub.CreditChanges()
	if len(cc) != 2 {
		t.Fatalf("credit changes %+v, want the allow-list install", cc)
	}
	rules := cc[1].InstallAllowList
	// OCS rule (1 downlink), APN DNS rules (1 uplink, 1 downlink), the
	// redirect server 192.0.2.80 both ways.
	if len(rules) != 5 || rules[0].Uplink || rules[0].Filter.Remote != netip.MustParsePrefix("203.0.113.0/24") || rules[0].Filter.RemotePort != 443 ||
		!rules[1].Uplink || rules[1].Filter.RemotePort != 53 || rules[3].Filter.Remote != netip.MustParsePrefix("192.0.2.80/32") || !rules[3].Uplink {
		t.Fatalf("allow-list %+v", rules)
	}
	if s := onlySession(t, f.s); cc[1].UplinkPDRID != s.UPFProvisioned.UplinkPDRID || cc[1].UEIP != s.UEIP {
		t.Fatalf("allow-list leg %d / %s", cc[1].UplinkPDRID, cc[1].UEIP)
	}
	got := waitRequests(t, ocs, 3)
	if r := got[2]; !r.hasUsed || r.used != 3000 || r.hasRequested {
		t.Fatalf("intermediate interrogation %+v, want USU and no RSU (RFC 4006 §5.6.2)", r)
	}

	// Validity-Time 1 s: re-interrogation without USU, answered with a grant.
	got = waitRequests(t, ocs, 4)
	if r := got[3]; r.hasUsed || !r.hasRequested {
		t.Fatalf("Validity-Time CCR-U %+v, want RSU and no USU", r)
	}
	waitFor(t, "the restriction to be lifted", func() bool { return len(f.stub.CreditChanges()) == 3 })
	lift := f.stub.CreditChanges()[2]
	if lift.Quota == nil || *lift.Quota != 7000 || !lift.RemoveQuotaAction || lift.RemoveAllowList == nil ||
		len(lift.RemoveAllowList.UplinkPDRs) != 2 || len(lift.RemoveAllowList.DownlinkPDRs) != 3 {
		t.Fatalf("lift %+v (remove %+v)", lift, lift.RemoveAllowList)
	}
	if f.s.handler.Sessions().Len() != 1 {
		t.Fatal("PDN connection released")
	}
	// A report now is an ordinary renewal again.
	f.report(7000)
	if got := waitRequests(t, ocs, 5); !got[4].hasUsed || !got[4].hasRequested {
		t.Fatalf("CCR-U after restore %+v", got[4])
	}
}

// TestFinalUnit_RestrictNowThenDenied: a CCA-U with RESTRICT_ACCESS and no
// grant restricts at once (zero quota + quota action + allow-list, no
// further CCR — RFC 4006 §5.6.2); a denial at Validity-Time releases the
// PDN connection.
func TestFinalUnit_RestrictNowThenDenied(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant,
		fuiAnswer{result: 2001, action: int32(gy.FinalUnitRestrictAccess), validity: 1},
		fuiAnswer{result: 4012, action: -1})
	f, _, _ := newFUIFixture(t, ocs, "reject", false, nil)
	f.report(5000)
	cc := f.stub.CreditChanges()
	if len(cc) != 2 || cc[0].Quota == nil || *cc[0].Quota != 0 || cc[0].SetQuotaAction == nil || cc[0].SetQuotaAction.Redirect != nil || len(cc[1].InstallAllowList) != 2 {
		t.Fatalf("credit changes %+v", cc)
	}
	if n := len(ocs.requests()); n != 2 {
		t.Fatalf("%d CCRs, want CCR-I and one CCR-U only", n)
	}
	f.expectPDNRelease(t)
}

// TestFinalUnit_DeniedCCAU: a failing CCA-U (4012) with no termination
// action is TS 23.203 §6.1.8's default termination action: release.
func TestFinalUnit_DeniedCCAU(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant, fuiAnswer{result: 4012, action: -1})
	f, _, _ := newFUIFixture(t, ocs, "static", false, nil)
	f.report(5000)
	f.expectPDNRelease(t)
	if r := f.stub.Renewals(); len(r) != 0 {
		t.Fatalf("renewals %+v", r)
	}
}

// TestFinalUnit_UnsupportedUPF: REDIRECT on a UPF without the features is
// RFC 4006 §8.35's default handling, TERMINATE.
func TestFinalUnit_UnsupportedUPF(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant, fuiAnswer{result: 2001, grant: 3000, action: int32(gy.FinalUnitRedirect), redirect: "http://x/"}, fuiAnswer{result: 2001, action: -1})
	f, _, _ := newFUIFixture(t, ocs, "reject", false, func(s *dataplane.StubProvisioner) { s.SetNoFinalUnitActions() })
	f.report(5000)
	if n := len(f.stub.CreditChanges()); n != 0 {
		t.Fatalf("%d credit changes on a UPF without QUOAC", n)
	}
	f.report(3000)
	f.expectPDNRelease(t)
}

// TestFinalUnit_CCAI covers the first interrogation: an OCS denial is
// rejected whatever gy.fallback says; no grant and no Final-Unit-Indication
// is rejected and the Gy session terminated; no grant with RESTRICT_ACCESS
// is established restricted (RFC 4006 §8.34).
func TestFinalUnit_CCAI(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		ocs := newScriptedOCS(t, fuiAnswer{result: 4012, action: -1})
		f, cause, _ := newFUIFixture(t, ocs, "static", false, nil)
		if cause != ie.CauseRequestRejected || f.s.handler.Sessions().Len() != 0 {
			t.Fatalf("cause %d, want %d (Request rejected)", cause, ie.CauseRequestRejected)
		}
		if got := ocs.requests(); len(got) != 1 {
			t.Fatalf("CCRs %+v, want no CCR-T after a denied CCR-I", got)
		}
	})
	t.Run("no grant", func(t *testing.T) {
		ocs := newScriptedOCS(t, fuiAnswer{result: 2001, action: -1})
		_, cause, _ := newFUIFixture(t, ocs, "static", false, nil)
		if cause != ie.CauseRequestRejected {
			t.Fatalf("cause %d", cause)
		}
		if got := waitRequests(t, ocs, 2); got[1].reqType != ccrTerminate {
			t.Fatalf("CCRs %+v, want CCR-T for the opened credit-control session", got)
		}
	})
	t.Run("restrict at once", func(t *testing.T) {
		ocs := newScriptedOCS(t, fuiAnswer{result: 2001, action: int32(gy.FinalUnitRestrictAccess), validity: 3600,
			rules: []string{"permit in ip from assigned to 203.0.113.9"}})
		f, cause, _ := newFUIFixture(t, ocs, "reject", false, nil)
		if cause != ie.CauseRequestAccepted {
			t.Fatalf("cause %d", cause)
		}
		ref := f.stub.Provisions()[0].Charging
		if ref.InitialVolumeQuotaBytes != 0 || ref.QuotaAction == nil || !ref.Online {
			t.Fatalf("provisioned charging %+v, want a zero quota with the quota action", ref)
		}
		cc := f.stub.CreditChanges()
		if len(cc) != 1 || len(cc[0].InstallAllowList) != 3 || cc[0].InstallAllowList[0].Filter.Remote != netip.MustParsePrefix("203.0.113.9/32") {
			t.Fatalf("credit changes %+v", cc)
		}
	})
}

// TestFinalUnit_HandoverWhileRestricted: the uplink allow-list moves to the
// new access leg (its Traffic Endpoint); downlink rules stay.
func TestFinalUnit_HandoverWhileRestricted(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant, fuiAnswer{result: 2001, action: int32(gy.FinalUnitRestrictAccess), validity: 3600})
	f, _, _ := newFUIFixture(t, ocs, "reject", true, nil)
	f.report(5000)
	if n := len(f.stub.CreditChanges()); n != 2 {
		t.Fatalf("%d credit changes before the handover", n)
	}
	accept(t, f.s, csReq(2, "001010000000777", "internet", netip.MustParseAddr("10.1.1.1"), ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5502, 5, ie.RATTypeWLAN, hiIndication))
	cc := f.stub.CreditChanges()
	if len(cc) != 3 {
		t.Fatalf("credit changes %+v, want the uplink allow-list moved", cc)
	}
	moved := cc[2]
	if moved.UplinkPDRID != 5 || len(moved.InstallAllowList) != 1 || !moved.InstallAllowList[0].Uplink {
		t.Fatalf("moved allow-list %+v, want the one uplink rule on leg PDR 5", moved)
	}
	if sw := f.stub.Switches(); len(sw) != 1 || !sw[0].TrafficEndpoint {
		t.Fatalf("switch %+v, want the new leg on a Traffic Endpoint", sw)
	}
}

// TestFinalUnit_DeleteSessionDuringFinalCCR: a Delete Session arriving
// while the final CCR-U is in flight is answered at once (the credit
// state does not hold it up), and the PDN connection is released once —
// the termination that follows finds it gone.
func TestFinalUnit_DeleteSessionDuringFinalCCR(t *testing.T) {
	ocs := newScriptedOCS(t, plainGrant, fuiAnswer{result: 2001, grant: 3000, action: int32(gy.FinalUnitTerminate)},
		fuiAnswer{result: 2001, action: -1, delay: 600 * time.Millisecond})
	f, _, _ := newFUIFixture(t, ocs, "reject", false, nil)
	f.report(5000)
	sess := onlySession(t, f.s)
	done := make(chan struct{})
	go func() { f.report(3000); close(done) }()
	time.Sleep(100 * time.Millisecond) // the final CCR-U is now waiting on the OCS
	raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: sess.SMFControlTEID, SequenceNumber: 9}, nil)
	start := time.Now()
	if cause, _ := acceptedCause(t, f.s.sendRecvRaw(t, raw)); cause != ie.CauseRequestAccepted {
		t.Fatalf("Delete Session cause %d", cause)
	}
	if d := time.Since(start); d > 400*time.Millisecond {
		t.Fatalf("Delete Session answered after %s: held up by the CCR in flight", d)
	}
	<-done
	time.Sleep(200 * time.Millisecond)
	if n := f.stub.Releases(); n != 1 {
		t.Fatalf("PFCP releases %d, want 1", n)
	}
	var ccrt int
	for _, r := range ocs.requests() {
		if r.reqType == ccrTerminate {
			ccrt++
		}
	}
	if ccrt != 1 {
		t.Fatalf("CCR-T sent %d times, want once", ccrt)
	}
	if raw := f.peer.next(t, 200*time.Millisecond); raw != nil {
		t.Fatal("Delete Bearer Request for a PDN connection already deleted by the peer")
	}
}
