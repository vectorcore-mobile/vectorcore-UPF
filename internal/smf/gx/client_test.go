package gx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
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
	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/smf/policy"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(nil, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

// fakePCRF is a minimal Diameter Gx server (TS 29.212 §5.1's PCRF role,
// for testing this package's PCEF/client role only — never used outside
// _test.go files, and never a real network-facing component of this
// project, see doc.go's hard scope boundary).
type fakePCRF struct {
	ts  *diamtest.Server
	mux *sm.StateMachine

	mu          sync.Mutex
	ccrCount    int
	lastCCRType int32
	conn        diam.Conn // set once the client's CCR-I connection reaches us
	raaResult   chan<- uint32
	ccrs        []*diam.Message // every CCR received, in order
}

func newFakePCRF(t *testing.T, ccaBuilder func(req *diam.Message) *diam.Message) *fakePCRF {
	return newFakePCRFImpl(t, ccaBuilder, nil)
}

// newFakePCRFWithRAR additionally records the client connection (so
// sendRAR can push an unsolicited RAR on it, matching TS 29.212 §5.6.4's
// PCRF-initiated PUSH) and captures the RAA's Result-Code onto raaResult.
func newFakePCRFWithRAR(t *testing.T, raaResult chan<- uint32) *fakePCRF {
	return newFakePCRFImpl(t, ccaWithRule, raaResult)
}

func newFakePCRFImpl(t *testing.T, ccaBuilder func(req *diam.Message) *diam.Message, raaResult chan<- uint32) *fakePCRF {
	t.Helper()
	if err := loadDictionary(); err != nil {
		t.Fatalf("loadDictionary: %v", err)
	}
	settings := &sm.Settings{
		OriginHost:  "pcrf.test",
		OriginRealm: "test",
		VendorID:    datatype.Unsigned32(vendor3GPP),
		ProductName: "fake-pcrf",
	}
	mux := sm.New(settings)
	f := &fakePCRF{mux: mux, raaResult: raaResult}
	mux.HandleIdx(diam.CommandIndex{AppID: gxApplicationID, Code: gxCCCommandCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		f.mu.Lock()
		f.ccrCount++
		f.ccrs = append(f.ccrs, m)
		f.conn = c
		if crt, err := m.FindAVP(avp.CCRequestType, 0); err == nil {
			if v, ok := crt.Data.(datatype.Enumerated); ok {
				f.lastCCRType = int32(v)
			}
		}
		f.mu.Unlock()
		resp := ccaBuilder(m)
		if _, err := resp.WriteTo(c); err != nil {
			t.Logf("fakePCRF: write CCA failed: %v", err)
		}
	}))
	mux.HandleIdx(diam.CommandIndex{AppID: gxApplicationID, Code: gxRACommandCode, Request: false}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		rcAVP, err := m.FindAVP(avp.ResultCode, 0)
		if err != nil {
			return
		}
		rc, _ := rcAVP.Data.(datatype.Unsigned32)
		if f.raaResult != nil {
			f.raaResult <- uint32(rc)
		}
	}))
	ts := diamtest.NewServer(mux, dict.Default)
	f.ts = ts
	return f
}

func (f *fakePCRF) close() { f.ts.Close() }

// sendRAR pushes an unsolicited RAR (TS 29.212 §5.6.4) on the connection
// the client's CCR-I already established, carrying one Charging-Rule-
// Install identical in shape to ccaWithRule's.
func (f *fakePCRF) sendRAR(gxSessionID string) error {
	f.mu.Lock()
	conn := f.conn
	f.mu.Unlock()
	if conn == nil {
		return fmt.Errorf("fakePCRF: no client connection yet")
	}
	m := diam.NewRequest(gxRACommandCode, gxApplicationID, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(gxSessionID))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(gxApplicationID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("smf.test"))
	m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0)) // RFC 6733 §8.18: AUTHORIZE_ONLY
	ruleDef := &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("gx-rule-rar")),
	}}
	m.NewAVP(avpChargingRuleInstallCode(), avp.Mbit|avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpChargingRuleDefinitionCode(), avp.Mbit|avp.Vbit, vendor3GPP, ruleDef),
	}})
	m.NewAVP(avpQoSInformation, avp.Mbit|avp.Vbit, vendor3GPP, apnAMBRQoS(3000000, 7000000))
	_, err := m.WriteTo(conn)
	return err
}

// apnAMBRQoS is a command-level QoS-Information carrying only an APN-AMBR
// (TS 29.212 §4.5.5.7), in bits per second.
func apnAMBRQoS(ulBps, dlBps uint32) *diam.GroupedAVP {
	return &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpAPNAggregateMaxBitrateUL, avp.Vbit, vendor3GPP, datatype.Unsigned32(ulBps)),
		diam.NewAVP(avpAPNAggregateMaxBitrateDL, avp.Vbit, vendor3GPP, datatype.Unsigned32(dlBps)),
	}}
}

func (f *fakePCRF) ccrCountAndLastType() (int, int32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ccrCount, f.lastCCRType
}

func successCCA(m *diam.Message) *diam.Message {
	a := m.Answer(diameterSuccess)
	sid, _ := m.FindAVP(avp.SessionID, 0)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(ccRequestTypeInitial))
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	return a
}

// ccaWithRule builds a success CCA carrying one Charging-Rule-Install
// with one Charging-Rule-Definition: QCI 1 (GBR), MBR/GBR both
// 128000bps=128kbps (rounds evenly), Precedence 7, two Flow-Information
// entries (UDP to the UE's port 12345 from anywhere, bidirectional; UDP
// from 198.51.100.7 port 5060 to UE ports 40000-40010, downlink) plus one
// that cannot be one packet filter (a port list), an
// Allocation-Retention-Priority of PL=3, both preemption AVPs ENABLED(0),
// and a command-level APN-AMBR of 2 Mbps up / 5 Mbps down (audit
// M-3/M-15).
func ccaWithRule(m *diam.Message) *diam.Message {
	a := successCCA(m)
	ruleDef := &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("gx-rule-1")),
		diam.NewAVP(avpFlowInformation, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpFlowDescription, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("permit out 17 from any to assigned 12345")),
			diam.NewAVP(avpFlowDirection, avp.Vbit, vendor3GPP, datatype.Enumerated(3)),
		}}),
		diam.NewAVP(avpFlowInformation, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpFlowDescription, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("permit out 17 from 198.51.100.7 5060 to assigned 40000-40010")),
			diam.NewAVP(avpFlowDirection, avp.Vbit, vendor3GPP, datatype.Enumerated(1)),
		}}),
		diam.NewAVP(avpFlowInformation, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpFlowDescription, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("permit out 17 from any 1,2 to assigned")),
		}}),
		diam.NewAVP(avpPrecedence, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(7)),
		diam.NewAVP(avpQoSInformation, avp.Mbit|avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpQoSClassIdentifier, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(1)),
			diam.NewAVP(avpMaxRequestedBandwidthUL, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(128000)),
			diam.NewAVP(avpMaxRequestedBandwidthDL, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(128000)),
			diam.NewAVP(avpGuaranteedBitrateUL, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(128000)),
			diam.NewAVP(avpGuaranteedBitrateDL, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(128000)),
			diam.NewAVP(avpAllocationRetentionPriority, avp.Mbit|avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpPriorityLevel, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(3)),
				diam.NewAVP(avpPreemptionCapability, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(0)),
				diam.NewAVP(avpPreemptionVulnerability, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(0)),
			}}),
		}}),
	}}
	a.NewAVP(avpChargingRuleInstallCode(), avp.Mbit|avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpChargingRuleDefinitionCode(), avp.Mbit|avp.Vbit, vendor3GPP, ruleDef),
	}})
	a.NewAVP(avpQoSInformation, avp.Mbit|avp.Vbit, vendor3GPP, apnAMBRQoS(2000000, 5000000))
	return a
}

func failureCCA(m *diam.Message) *diam.Message {
	a := m.Answer(5012) // DIAMETER_UNABLE_TO_COMPLY
	sid, _ := m.FindAVP(avp.SessionID, 0)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(ccRequestTypeInitial))
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	return a
}

// dialTestClient builds a Client backed by internal/diameter/peer (Stage C
// Phase 9c; as of the unification fix-up documented in
// docs/compliance/phase10d-unified-diameter-manager.md, the Manager is
// constructed by the caller, not owned by Client — mirroring
// cmd/vectorcore-smf/main.go's own construction order) pointed at addr as
// its sole configured peer, starts the Manager's connect loop in the
// background (Start blocks, matching peer.Manager.Start's own contract),
// and waits for that peer to reach Ready before returning — connectLoop
// connects asynchronously, so (unlike Phase 9's synchronous Dial, which
// failed fast on a bad initial connect) a caller must wait for readiness
// rather than trust a returned error.
func dialTestClient(t *testing.T, addr string, rar RARHandler) *Client {
	t.Helper()
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test",
		VendorID: vendor3GPP, ProductName: "vectorcore-smf-test",
		RetryDelay: 50 * time.Millisecond,
		Peers:      []peer.PeerConfig{{Name: "test-pcrf", Address: addr}},
	}, discardLogger())
	cfg := Config{
		OriginHost: "smf.test", OriginRealm: "test",
		DestinationRealm: "test", RequestTimeoutSeconds: 3,
	}
	c, err := New(peers, cfg, rar, discardLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.peers.HasReadyPeer(gxApplicationID) {
			return c
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("gx test client never reached Ready against %s", addr)
	return nil
}

func TestSendCCRI_SuccessWithRule(t *testing.T) {
	pcrf := newFakePCRF(t, ccaWithRule)
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet", UEIP: net.ParseIP("10.45.0.2")})
	if err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	if res.ResultCode != diameterSuccess {
		t.Fatalf("ResultCode = %d, want %d", res.ResultCode, diameterSuccess)
	}
	if res.GxSessionID == "" {
		t.Fatal("GxSessionID is empty on success")
	}
	if len(res.Rules) != 1 {
		t.Fatalf("len(Rules) = %d, want 1", len(res.Rules))
	}
	r := res.Rules[0]
	if r.Name != "gx-rule-1" {
		t.Errorf("Name = %q, want gx-rule-1", r.Name)
	}
	if !r.HasQoS || r.QCI != 1 {
		t.Errorf("QCI = %d (HasQoS=%v), want 1", r.QCI, r.HasQoS)
	}
	if !r.HasMBR || r.MBRULKbps != 128 || r.MBRDLKbps != 128 {
		t.Errorf("MBR = (%d,%d), want (128,128)", r.MBRULKbps, r.MBRDLKbps)
	}
	if !r.HasGBR || r.GBRULKbps != 128 || r.GBRDLKbps != 128 {
		t.Errorf("GBR = (%d,%d), want (128,128)", r.GBRULKbps, r.GBRDLKbps)
	}
	if r.PL != 3 || r.PCI != 0 || r.PVI != 0 {
		t.Errorf("ARP = (PL=%d,PCI=%d,PVI=%d), want (3,0,0)", r.PL, r.PCI, r.PVI)
	}
	// Audit M-15: every expressible Flow-Information, with the remote end
	// from "from" and the UE's ports from "to" (an "out" rule).
	wantFlows := []policy.Flow{
		{Direction: tft.DirectionBidirection, HasProtocol: true, Protocol: 17, LocalPortLo: 12345, LocalPortHi: 12345},
		{Direction: tft.DirectionDownlink, HasProtocol: true, Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.7/32"),
			RemotePortLo: 5060, RemotePortHi: 5060, LocalPortLo: 40000, LocalPortHi: 40010},
	}
	if !reflect.DeepEqual(r.Flows, wantFlows) {
		t.Errorf("Flows = %+v, want %+v", r.Flows, wantFlows)
	}
	if !r.HasPrecedence || r.Precedence != 7 {
		t.Errorf("Precedence = %d (%v), want 7", r.Precedence, r.HasPrecedence)
	}
	if !r.Key().GBR() {
		t.Error("Key().GBR() = false, want true for QCI 1")
	}
	// Audit M-3: the command-level APN-AMBR, bps -> kbps.
	if res.APNAMBR == nil || res.APNAMBR.UL != 2000 || res.APNAMBR.DL != 5000 {
		t.Errorf("APNAMBR = %+v, want UL 2000 DL 5000 kbps", res.APNAMBR)
	}
}

func TestSendCCRI_PCRFRejects(t *testing.T) {
	pcrf := newFakePCRF(t, failureCCA)
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet", UEIP: net.ParseIP("10.45.0.2")})
	if err != nil {
		t.Fatalf("SendCCRI unexpected transport error: %v", err)
	}
	if res.ResultCode == diameterSuccess {
		t.Fatal("ResultCode = 2001, want a failure code")
	}
	if res.GxSessionID != "" {
		t.Errorf("GxSessionID = %q, want empty on failure", res.GxSessionID)
	}
	if len(res.Rules) != 0 {
		t.Errorf("len(Rules) = %d, want 0 on failure", len(res.Rules))
	}
}

func TestSendCCRT_SetsTerminationRequestType(t *testing.T) {
	pcrf := newFakePCRF(t, successCCA)
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.SendCCRT(ctx, "smf.test;123;456")

	// SendCCRT is fire-and-forget/best-effort (no returned error) —
	// verify indirectly via the fake PCRF's recorded CC-Request-Type.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if n, typ := pcrf.ccrCountAndLastType(); n > 0 {
			if typ != ccRequestTypeTerminate {
				t.Fatalf("CC-Request-Type = %d, want %d (TERMINATION_REQUEST)", typ, ccRequestTypeTerminate)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("fake PCRF never received the CCR-T")
}

type recordingRAR struct {
	mu      sync.Mutex
	called  bool
	gxSID   string
	install []policy.DynamicRule
	removed []string
	ambr    *policy.AMBR
}

func (r *recordingRAR) HandleReAuth(gxSessionID string, ra ReAuth) uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.called, r.gxSID, r.install, r.removed, r.ambr = true, gxSessionID, ra.Install, ra.RemoveNames, ra.APNAMBR
	return 2001
}

func (r *recordingRAR) snapshot() (bool, string, int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.called, r.gxSID, len(r.install), len(r.removed)
}

// TestRAR_AppliesAndAnswers drives a full RAR/RAA round trip: the fake
// PCRF sends an unsolicited RAR after CCR-I establishes a session, this
// package's Client answers it via the registered RARHandler and replies
// RAA — the fake PCRF's own answer-side handler observes the RAA
// Result-Code.
func TestRAR_AppliesAndAnswers(t *testing.T) {
	raaResult := make(chan uint32, 1)
	pcrf := newFakePCRFWithRAR(t, raaResult)
	defer pcrf.close()

	rar := &recordingRAR{}
	c := dialTestClient(t, pcrf.ts.Addr, rar)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet", UEIP: net.ParseIP("10.45.0.2")})
	if err != nil || res.ResultCode != diameterSuccess {
		t.Fatalf("SendCCRI: res=%+v err=%v", res, err)
	}

	if err := pcrf.sendRAR(res.GxSessionID); err != nil {
		t.Fatalf("fake PCRF: sendRAR: %v", err)
	}

	select {
	case rc := <-raaResult:
		if rc != diameterSuccess {
			t.Errorf("RAA Result-Code = %d, want %d", rc, diameterSuccess)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RAA")
	}

	called, gxSID, nInstall, _ := rar.snapshot()
	if !called {
		t.Fatal("RARHandler.HandleReAuth was never called")
	}
	if gxSID != res.GxSessionID {
		t.Errorf("HandleReAuth gxSessionID = %q, want %q", gxSID, res.GxSessionID)
	}
	if nInstall != 1 {
		t.Errorf("HandleReAuth install count = %d, want 1", nInstall)
	}
	rar.mu.Lock()
	ambr := rar.ambr
	rar.mu.Unlock()
	if ambr == nil || ambr.UL != 3000 || ambr.DL != 7000 {
		t.Errorf("HandleReAuth APN-AMBR = %+v, want UL 3000 DL 7000 kbps", ambr)
	}
}

// ccrsSnapshot returns the CCRs received so far.
func (f *fakePCRF) ccrsSnapshot() []*diam.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*diam.Message(nil), f.ccrs...)
}

// ccaArming builds a success CCA arming the given Event-Triggers (TS
// 29.212 §5.3.7), echoing the request's CC-Request-Type/Number. For a
// CCR-U it also carries a Charging-Rule-Remove for "old-rule".
func ccaArming(triggers ...uint32) func(*diam.Message) *diam.Message {
	return func(m *diam.Message) *diam.Message {
		a := m.Answer(diameterSuccess)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		crt, _ := m.FindAVP(avp.CCRequestType, 0)
		crn, _ := m.FindAVP(avp.CCRequestNumber, 0)
		a.NewAVP(avp.CCRequestType, avp.Mbit, 0, crt.Data)
		a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, crn.Data)
		for _, tr := range triggers {
			a.NewAVP(avpEventTrigger, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(tr))
		}
		if v, _ := crt.Data.(datatype.Enumerated); v == ccRequestTypeUpdate {
			a.NewAVP(avpChargingRuleRemoveCode(), avp.Mbit|avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("old-rule")),
			}})
		}
		return a
	}
}

func enumAVP(t *testing.T, m *diam.Message, code uint32, vendor uint32) []uint32 {
	t.Helper()
	avps, _ := m.FindAVPs(code, vendor)
	var out []uint32
	for _, a := range avps {
		switch v := a.Data.(type) {
		case datatype.Enumerated:
			out = append(out, uint32(v))
		case datatype.Unsigned32:
			out = append(out, uint32(v))
		default:
			t.Fatalf("AVP %d has data type %T", code, a.Data)
		}
	}
	return out
}

// TestSendCCRI_IPCANTypePerAccess (audit M-2): CCR-I carries IP-CAN-Type
// "Non-3GPP-EPS (6)" for a non-3GPP session and "3GPP-EPS (5)" by
// default (TS 29.212 §5.3.27).
func TestSendCCRI_IPCANTypePerAccess(t *testing.T) {
	pcrf := newFakePCRF(t, successCCA)
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "ims", IPCANType: IPCANTypeNon3GPPEPS}); err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	if _, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000002", APN: "ims"}); err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	ccrs := pcrf.ccrsSnapshot()
	if got := enumAVP(t, ccrs[0], avpIPCANType, vendor3GPP); len(got) != 1 || got[0] != 6 {
		t.Fatalf("non-3GPP IP-CAN-Type = %v, want [6]", got)
	}
	if got := enumAVP(t, ccrs[1], avpIPCANType, vendor3GPP); len(got) != 1 || got[0] != 5 {
		t.Fatalf("default IP-CAN-Type = %v, want [5]", got)
	}
}

// TestSendCCRUAccessChange_Armed (audit M-2): with RAT_CHANGE and
// IP-CAN_CHANGE armed in the CCA-I, an access change sends CCR-U
// (UPDATE_REQUEST, CC-Request-Number 1) carrying both Event-Triggers,
// IP-CAN-Type, RAT-Type (V, not M — Table 5.3.1), AN-GW-Address and
// AN-Trusted; the CCA-U's rule removals come back; the following CCR-T
// uses CC-Request-Number 2 (RFC 4006 §8.2; audit L-8).
func TestSendCCRUAccessChange_Armed(t *testing.T) {
	pcrf := newFakePCRF(t, ccaArming(eventTriggerRATChange, eventTriggerIPCANChange))
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "ims"})
	if err != nil || res.ResultCode != diameterSuccess {
		t.Fatalf("SendCCRI: %+v, %v", res, err)
	}
	upd, err := c.SendCCRUAccessChange(ctx, AccessChangeParams{
		GxSessionID: res.GxSessionID, IPCANType: IPCANTypeNon3GPPEPS,
		HasRATType: true, RATType: 0, // WLAN
		ANGWAddress:  net.ParseIP("192.0.2.7"),
		HasANTrusted: true, ANTrusted: ANUntrusted,
	})
	if err != nil || upd.ResultCode != diameterSuccess {
		t.Fatalf("SendCCRUAccessChange: %+v, %v", upd, err)
	}
	if len(upd.RemoveNames) != 1 || upd.RemoveNames[0] != "old-rule" {
		t.Fatalf("RemoveNames = %v, want [old-rule]", upd.RemoveNames)
	}
	ccrs := pcrf.ccrsSnapshot()
	if len(ccrs) != 2 {
		t.Fatalf("CCRs = %d, want 2", len(ccrs))
	}
	u := ccrs[1]
	if got := enumAVP(t, u, avp.CCRequestType, 0); got[0] != ccRequestTypeUpdate {
		t.Fatalf("CC-Request-Type = %v, want 2 (UPDATE_REQUEST)", got)
	}
	if got := enumAVP(t, u, avp.CCRequestNumber, 0); got[0] != 1 {
		t.Fatalf("CC-Request-Number = %v, want 1", got)
	}
	if got := enumAVP(t, u, avpEventTrigger, vendor3GPP); len(got) != 2 {
		t.Fatalf("Event-Trigger = %v, want IP-CAN_CHANGE and RAT_CHANGE", got)
	}
	if got := enumAVP(t, u, avpIPCANType, vendor3GPP); len(got) != 1 || got[0] != 6 {
		t.Fatalf("IP-CAN-Type = %v, want [6]", got)
	}
	rat, err := u.FindAVP(avpRATType, vendor3GPP)
	if err != nil || rat.Flags&avp.Mbit != 0 || rat.Flags&avp.Vbit == 0 {
		t.Fatalf("RAT-Type = %+v, %v; want present with V set and M clear", rat, err)
	}
	if v, _ := rat.Data.(datatype.Enumerated); v != 0 {
		t.Fatalf("RAT-Type = %v, want 0 (WLAN)", v)
	}
	if a, err := u.FindAVP(avpANGWAddress, vendor3GPP); err != nil || !net.IP(a.Data.(datatype.Address)).Equal(net.ParseIP("192.0.2.7")) {
		t.Fatalf("AN-GW-Address = %+v, %v", a, err)
	}
	if got := enumAVP(t, u, avpANTrusted, vendor3GPP); len(got) != 1 || got[0] != 1 {
		t.Fatalf("AN-Trusted = %v, want [1] (UNTRUSTED)", got)
	}

	c.SendCCRT(ctx, res.GxSessionID)
	ccrs = pcrf.ccrsSnapshot()
	if got := enumAVP(t, ccrs[2], avp.CCRequestNumber, 0); got[0] != 2 {
		t.Fatalf("CCR-T CC-Request-Number = %v, want 2", got)
	}
}

// TestSendCCRUAccessChange_NotArmed: RAT_CHANGE/IP-CAN_CHANGE need
// provisioning (§5.3.7), so with neither armed nothing is sent; RAR
// carrying NO_EVENT_TRIGGERS disarms previously armed triggers.
func TestSendCCRUAccessChange_NotArmed(t *testing.T) {
	pcrf := newFakePCRF(t, successCCA)
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "ims"})
	if err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	if _, err := c.SendCCRUAccessChange(ctx, AccessChangeParams{GxSessionID: res.GxSessionID, IPCANType: IPCANType3GPPEPS}); !errors.Is(err, ErrAccessChangeNotArmed) {
		t.Fatalf("err = %v, want ErrAccessChangeNotArmed", err)
	}
	if n := len(pcrf.ccrsSnapshot()); n != 1 {
		t.Fatalf("CCRs = %d, want 1 (no CCR-U)", n)
	}
	// Arm via a synthetic CCA, then disarm via a synthetic RAR.
	cca := diam.NewMessage(gxCCCommandCode, 0, gxApplicationID, 0, 0, dict.Default)
	cca.NewAVP(avpEventTrigger, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(eventTriggerRATChange))
	c.mu.Lock()
	applyEventTriggers(c.sessions[res.GxSessionID], cca)
	armed := c.sessions[res.GxSessionID].triggers[eventTriggerRATChange]
	c.mu.Unlock()
	if !armed {
		t.Fatal("RAT_CHANGE not armed by CCA")
	}
	rar := diam.NewMessage(gxRACommandCode, diam.RequestFlag, gxApplicationID, 0, 0, dict.Default)
	rar.NewAVP(avpEventTrigger, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(eventTriggerNoEventTriggers))
	c.mu.Lock()
	applyEventTriggers(c.sessions[res.GxSessionID], rar)
	n := len(c.sessions[res.GxSessionID].triggers)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("triggers after NO_EVENT_TRIGGERS = %d, want 0", n)
	}
}

// TestRATTypeFromGTP: TS 29.212 Annex C Table C-1 rows.
func TestRATTypeFromGTP(t *testing.T) {
	for gtp, want := range map[uint8]uint32{1: 1000, 2: 1001, 3: 0, 4: 1002, 6: 1004, 7: 1, 8: 1005} {
		if got, ok := RATTypeFromGTP(gtp); !ok || got != want {
			t.Errorf("RATTypeFromGTP(%d) = %d, %v; want %d", gtp, got, ok, want)
		}
	}
	for _, gtp := range []uint8{0, 5, 9, 10, 255} {
		if _, ok := RATTypeFromGTP(gtp); ok {
			t.Errorf("RATTypeFromGTP(%d) mapped; Table C-1 has no row", gtp)
		}
	}
}

// TestSendCCRI_SubscribedAPNAMBR (audit M-3): TS 29.212 §4.5.1 "The PCEF
// shall also include the APN-AMBR if available using the
// APN-Aggregate-Max-Bitrate-DL/UL AVPs" — in QoS-Information, bits per
// second, V set and M clear (Table 5.3.1); absent when not known.
func TestSendCCRI_SubscribedAPNAMBR(t *testing.T) {
	pcrf := newFakePCRF(t, successCCA)
	defer pcrf.close()
	c := dialTestClient(t, pcrf.ts.Addr, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet", APNAMBR: &policy.AMBR{UL: 1500, DL: 6000}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000002", APN: "internet"}); err != nil {
		t.Fatal(err)
	}
	ccrs := pcrf.ccrsSnapshot()
	if len(ccrs) != 2 {
		t.Fatalf("%d CCRs", len(ccrs))
	}
	q, err := ccrs[0].FindAVP(avpQoSInformation, vendor3GPP)
	if err != nil {
		t.Fatalf("CCR-I without QoS-Information: %v", err)
	}
	g := q.Data.(*diam.GroupedAVP)
	for code, want := range map[uint32]uint32{avpAPNAggregateMaxBitrateUL: 1500000, avpAPNAggregateMaxBitrateDL: 6000000} {
		a := findChild(g, code, vendor3GPP)
		if a == nil || uint32(a.Data.(datatype.Unsigned32)) != want {
			t.Fatalf("AVP %d = %v, want %d bps", code, a, want)
		}
		if a.Flags&avp.Mbit != 0 || a.Flags&avp.Vbit == 0 {
			t.Errorf("AVP %d flags %#x, want V set and M clear", code, a.Flags)
		}
	}
	if _, err := ccrs[1].FindAVP(avpQoSInformation, vendor3GPP); err == nil {
		t.Error("QoS-Information sent with no subscribed APN-AMBR")
	}
}
