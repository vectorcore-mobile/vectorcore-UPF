package gx

import (
	"context"
	"fmt"
	"log/slog"
	"net"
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
	_, err := m.WriteTo(conn)
	return err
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
// 128000bps=128kbps (rounds evenly), a single UDP/12345 Flow-Description,
// and an Allocation-Retention-Priority of PL=3, both preemption AVPs
// ENABLED(0).
func ccaWithRule(m *diam.Message) *diam.Message {
	a := successCCA(m)
	ruleDef := &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("gx-rule-1")),
		diam.NewAVP(avpFlowInformation, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpFlowDescription, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString("permit out 17 from any to assigned 12345")),
			diam.NewAVP(avpFlowDirection, avp.Vbit, vendor3GPP, datatype.Enumerated(3)),
		}}),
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
	if !r.HasFilter || r.Protocol != 17 || !r.HasRemotePort || r.RemotePort != 12345 {
		t.Errorf("filter = (proto=%d has=%v port=%d has=%v), want (17,true,12345,true)", r.Protocol, r.HasFilter, r.RemotePort, r.HasRemotePort)
	}
	if !r.NeedsDedicatedBearer() {
		t.Error("NeedsDedicatedBearer() = false, want true for GBR QCI 1")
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
}

func (r *recordingRAR) HandleReAuth(gxSessionID string, install []policy.DynamicRule, removeNames []string) uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.called, r.gxSID, r.install, r.removed = true, gxSessionID, install, removeNames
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
}
