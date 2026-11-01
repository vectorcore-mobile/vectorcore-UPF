package attach_test

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/diamtest"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"

	"vectorcore-upf/internal/diameter/peer"
	"vectorcore-upf/internal/smf/attach"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/policy"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// spyProvisioner records the SessionRef it was given, so tests can assert
// on what Establish resolved without needing a live UPF (Stage F Phase 14
// — internal/smf/dataplane's own package has no dedicated test file,
// documented pre-existing gap; this package's own resolution logic is
// exactly what's under test here, not PFCPProvisioner's wire construction,
// which internal/upf/pfcpserver's wire-level tests already cover).
type spyProvisioner struct {
	lastRef dataplane.SessionRef
}

func (s *spyProvisioner) Provision(_ context.Context, sess dataplane.SessionRef) (dataplane.Provisioned, error) {
	s.lastRef = sess
	return dataplane.Provisioned{SEID: 1}, nil
}
func (s *spyProvisioner) Release(context.Context, dataplane.SessionRef, dataplane.Provisioned) dataplane.Usage {
	return dataplane.Usage{}
}
func (s *spyProvisioner) RenewVolumeQuota(context.Context, uint64, uint32, uint64) error { return nil }
func (s *spyProvisioner) ModifyBearer(context.Context, dataplane.BearerChange) error     { return nil }
func (s *spyProvisioner) ProvisionBearer(context.Context, dataplane.BearerRules) (dataplane.FTEID, error) {
	return dataplane.FTEID{}, nil
}
func (s *spyProvisioner) ReleaseBearer(context.Context, uint64, ...dataplane.BearerSlot) error {
	return nil
}
func (s *spyProvisioner) UpdateBearerDownlinkPeer(context.Context, uint64, uint8, dataplane.FTEID, dataplane.Marking) error {
	return nil
}
func (s *spyProvisioner) UpdateDownlinkPeers(context.Context, dataplane.DownlinkPeerUpdate) error {
	return nil
}
func (s *spyProvisioner) UpdateDefaultBearerQoS(context.Context, uint64, dataplane.SessionQoS) error {
	return nil
}
func (s *spyProvisioner) SwitchAccessLeg(context.Context, dataplane.AccessLegSwitch) (dataplane.AccessLeg, error) {
	return dataplane.AccessLeg{}, nil
}
func (s *spyProvisioner) RemoveAccessLeg(context.Context, uint64, uint16, bool) error { return nil }
func (s *spyProvisioner) ChangeCredit(context.Context, dataplane.CreditChange) (dataplane.AllowList, error) {
	return dataplane.AllowList{}, nil
}
func (s *spyProvisioner) SupportsFinalUnitActions(bool) bool { return true }
func (s *spyProvisioner) Forget(dataplane.Provisioned)       {}

// TestEstablish_HeaderEnrichmentResolvedFromMSISDN (Stage F Phase 14)
// proves Establish resolves an enabled APN's header-enrichment content
// from the session's MSISDN and passes it to the Provisioner.
func TestEstablish_HeaderEnrichmentResolvedFromMSISDN(t *testing.T) {
	dp := &spyProvisioner{}
	rule := policy.Rule{HeaderEnrichment: policy.HeaderEnrichmentRule{
		Enabled: true, HeaderName: "X-WAP-Network-Client-MSISDN", SourceAttribute: policy.SourceAttributeMSISDN,
	}}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "mms", MSISDN: "15551234567",
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: rule,
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	he := dp.lastRef.HeaderEnrichment
	if !he.Enabled {
		t.Fatal("SessionRef.HeaderEnrichment.Enabled = false, want true")
	}
	if he.HeaderName != "X-WAP-Network-Client-MSISDN" || he.HeaderValue != "15551234567" {
		t.Fatalf("HeaderEnrichment = %+v, want {HeaderName:X-WAP-Network-Client-MSISDN HeaderValue:15551234567}", he)
	}
}

// TestEstablish_HeaderEnrichmentSkippedWhenNoMSISDN proves Establish does
// not attach an empty-valued Header Enrichment IE when the configured
// source attribute has no value for this session (e.g. no MSISDN in the
// Create Session Request) — sending an empty header value would be worse
// than omitting the IE entirely.
func TestEstablish_HeaderEnrichmentSkippedWhenNoMSISDN(t *testing.T) {
	dp := &spyProvisioner{}
	rule := policy.Rule{HeaderEnrichment: policy.HeaderEnrichmentRule{
		Enabled: true, HeaderName: "X-WAP-Network-Client-MSISDN", SourceAttribute: policy.SourceAttributeMSISDN,
	}}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "mms", MSISDN: "", // no MSISDN
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: rule,
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	if dp.lastRef.HeaderEnrichment.Enabled {
		t.Fatalf("HeaderEnrichment.Enabled = true with no MSISDN available, want false: %+v", dp.lastRef.HeaderEnrichment)
	}
}

// TestEstablish_HeaderEnrichmentDisabledByDefault proves an APN with no
// header-enrichment rule configured (the zero value policy.Rule{}) never
// attaches Header Enrichment content, matching every other per-APN opt-in
// in this project (default disabled).
func TestEstablish_HeaderEnrichmentDisabledByDefault(t *testing.T) {
	dp := &spyProvisioner{}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "internet", MSISDN: "15551234567",
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: policy.Rule{},
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	if dp.lastRef.HeaderEnrichment.Enabled {
		t.Fatalf("HeaderEnrichment.Enabled = true for an APN with no header_enrichment configured, want false: %+v", dp.lastRef.HeaderEnrichment)
	}
}

// --- Gx CCR-I failure / local_policy fallback tests ---
//
// internal/smf/attach.Establish takes a concrete *gx.Client (not an
// interface), so proving the fallback path fires on a real Gx failure
// needs a real Client dialed against a fake PCRF — the same live-server
// pattern internal/smf/gx/client_test.go's own tests use. That harness
// (fakePCRF, dialTestClient) is declared in package gx (whitebox, not
// gx_test) so it is not importable here; this is a minimal from-scratch
// equivalent built only from gx's exported API (gx.New/gx.Config/
// gx.CCRIParams/gx.CCAResult) and go-diameter's own exported primitives.
// gxApplicationID/gxCCCommandCode/vendor3GPP/ccRequestTypeInitial below
// are the same TS 29.212 §5.1/§5.6.2 / RFC 4006 §8.7 spec constants
// internal/smf/gx/client.go and mapping.go already cite and use — this
// file cannot reference those unexported identifiers across the package
// boundary, so it re-declares the same spec-derived values rather than
// use the client under test to derive them.
const (
	fakeGxApplicationID    = 16777238 // TS 29.212 §5.1
	fakeGxCCCommandCode    = 272      // TS 29.212 §5.6.2 (RFC 4006 base CC command code)
	fakeGxVendor3GPP       = 10415    // TS 29.212 §5.1: IANA vendor ID for 3GPP
	fakeGxCCRequestInitial = 1        // RFC 4006 §8.7 INITIAL_REQUEST
)

// fakeGxPCRF is a minimal Diameter Gx server answering every CCR-I with a
// fixed Result-Code, just enough to drive attach.Establish's Gx-failure
// branch through a real *gx.Client — see the doc comment above for why
// this can't reuse internal/smf/gx's own fakePCRF.
type fakeGxPCRF struct {
	ts         *diamtest.Server
	resultCode uint32
	// ambrBps, when set, is a command-level APN-AMBR {UL, DL} in bps the
	// CCA authorizes (audit M-3).
	ambrBps *[2]uint32
}

func newFakeGxPCRF(t *testing.T, resultCode uint32) *fakeGxPCRF {
	t.Helper()
	settings := &sm.Settings{
		OriginHost:  "pcrf.test",
		OriginRealm: "test",
		VendorID:    datatype.Unsigned32(fakeGxVendor3GPP),
		ProductName: "fake-pcrf",
	}
	mux := sm.New(settings)
	f := &fakeGxPCRF{resultCode: resultCode}
	mux.HandleIdx(diam.CommandIndex{AppID: fakeGxApplicationID, Code: fakeGxCCCommandCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		a := m.Answer(f.resultCode)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(fakeGxCCRequestInitial))
		a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
		if f.ambrBps != nil {
			// TS 29.212 §5.3.39/§5.3.40 (AVP codes 1040/1041), command-level
			// QoS-Information (§4.5.5.7, code 1016).
			a.NewAVP(1016, avp.Mbit|avp.Vbit, fakeGxVendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(1041, avp.Vbit, fakeGxVendor3GPP, datatype.Unsigned32(f.ambrBps[0])),
				diam.NewAVP(1040, avp.Vbit, fakeGxVendor3GPP, datatype.Unsigned32(f.ambrBps[1])),
			}})
		}
		if _, err := a.WriteTo(c); err != nil {
			t.Logf("fakeGxPCRF: write CCA failed: %v", err)
		}
	}))
	f.ts = diamtest.NewServer(mux, dict.Default)
	return f
}

func (f *fakeGxPCRF) close() { f.ts.Close() }

// dialGxTestClient mirrors internal/smf/gx/client_test.go's dialTestClient:
// builds a real *gx.Client backed by internal/diameter/peer, starts the
// Manager's connect loop, and waits for Ready before returning.
func dialGxTestClient(t *testing.T, addr string) *gx.Client {
	t.Helper()
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test",
		VendorID: fakeGxVendor3GPP, ProductName: "vectorcore-smf-attach-test",
		RetryDelay: 50 * time.Millisecond,
		Peers:      []peer.PeerConfig{{Name: "test-pcrf", Address: addr}},
	}, discardLogger())
	c, err := gx.New(peers, gx.Config{
		OriginHost: "smf.test", OriginRealm: "test",
		DestinationRealm: "test", RequestTimeoutSeconds: 3,
	}, nil, discardLogger())
	if err != nil {
		t.Fatalf("gx.New: %v", err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if peers.HasReadyPeer(fakeGxApplicationID) {
			return c
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("gx test client never reached Ready against fake PCRF")
	return nil
}

// TestEstablish_GxFailureNoFallbackRejects is the regression case: an APN
// with no FallbackPolicy configured must still reject the session on Gx
// CCR-I failure exactly as before this restructure (Cause=System Failure),
// never silently proceed.
func TestEstablish_GxFailureNoFallbackRejects(t *testing.T) {
	pcrf := newFakeGxPCRF(t, 5012) // DIAMETER_UNABLE_TO_COMPLY
	defer pcrf.close()
	gxClient := dialGxTestClient(t, pcrf.ts.Addr)

	dp := &spyProvisioner{}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "internet",
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: policy.Rule{},
		GxClient: gxClient, FallbackPolicy: nil, // no fallback configured
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err == nil {
		t.Fatal("Establish succeeded despite Gx CCR-I failure and no FallbackPolicy, want an error")
	}
}

// TestEstablish_GxFailureWithFallbackSucceeds proves the new behavior: an
// APN whose FallbackPolicy is set falls back to that policy's AMBR/
// DedicatedBearer when Gx CCR-I fails, instead of rejecting the session —
// driven through a real *gx.Client talking to a fake PCRF that answers
// every CCR-I with a failure Result-Code.
func TestEstablish_GxFailureWithFallbackSucceeds(t *testing.T) {
	pcrf := newFakeGxPCRF(t, 5012) // DIAMETER_UNABLE_TO_COMPLY
	defer pcrf.close()
	gxClient := dialGxTestClient(t, pcrf.ts.Addr)

	fallback := &policy.FallbackPolicy{
		AMBR: policy.AMBR{UL: 5000, DL: 20000},
		DedicatedBearer: &policy.DedicatedBearerRule{
			QCI: 1, PL: 2,
			GBRULKbps: 64, GBRDLKbps: 64, MBRULKbps: 64, MBRDLKbps: 64,
			HasProtocol: true, Protocol: 17,
			HasRemotePort: true, RemotePort: 5060,
		},
	}

	dp := &spyProvisioner{}
	result, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "ims",
		UEIP: netip.MustParseAddr("10.45.0.3"), Policy: policy.Rule{},
		GxClient: gxClient, FallbackPolicy: fallback,
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v, want success via local_policy fallback", err)
	}
	if !dp.lastRef.QoS.HasMBR || dp.lastRef.QoS.MBRUL != 5000 || dp.lastRef.QoS.MBRDL != 20000 {
		t.Fatalf("QoS = %+v, want HasMBR=true MBRUL=5000 MBRDL=20000 from fallback AMBR", dp.lastRef.QoS)
	}
	if result.FallbackDedicatedBearer == nil {
		t.Fatal("Result.FallbackDedicatedBearer = nil, want the fallback policy's DedicatedBearer")
	}
	if result.FallbackDedicatedBearer.QCI != 1 {
		t.Errorf("FallbackDedicatedBearer.QCI = %d, want 1", result.FallbackDedicatedBearer.QCI)
	}
}

// TestEstablish_DSCPByQCIUnaffectedByGxFailure proves dscp_by_qci
// resolution stays entirely independent of Gx CCR-I success/failure — it
// is always-on per-APN config (policy.Rule.DSCPByQCI), never part of
// FallbackPolicy, per policy.Rule's doc comment.
func TestEstablish_DSCPByQCIUnaffectedByGxFailure(t *testing.T) {
	pcrf := newFakeGxPCRF(t, 5012) // DIAMETER_UNABLE_TO_COMPLY
	defer pcrf.close()
	gxClient := dialGxTestClient(t, pcrf.ts.Addr)

	rule := policy.Rule{DSCPByQCI: map[uint8]uint8{9: 26}}
	fallback := &policy.FallbackPolicy{AMBR: policy.AMBR{UL: 1000, DL: 1000}}

	dp := &spyProvisioner{}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "internet",
		UEIP: netip.MustParseAddr("10.45.0.4"), Policy: rule,
		PeerQoS:  attach.PeerQoS{QCI: 9},
		GxClient: gxClient, FallbackPolicy: fallback,
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	if !dp.lastRef.QoS.HasDSCP || dp.lastRef.QoS.DSCP != 26 {
		t.Fatalf("QoS.DSCP = %+v, want HasDSCP=true DSCP=26 from dscp_by_qci[9] regardless of Gx failure", dp.lastRef.QoS)
	}
}

// TestEstablish_APNAMBR (audit M-3): the session QER's MBR is the
// APN-AMBR — TS 23.401 §4.7.3: "The subscribed APN-AMBR ... applies as
// APN-AMBR unless the APN-AMBR is modified by ... the PDN GW, based on
// local policy ... or PCRF interactions" — never the default bearer's
// Bearer QoS MBR.
func TestEstablish_APNAMBR(t *testing.T) {
	sub := &policy.AMBR{UL: 4000, DL: 8000}
	run := func(t *testing.T, gxResult uint32, ccaAMBR *[2]uint32, fallback *policy.FallbackPolicy, subscribed *policy.AMBR) (*attach.Result, dataplane.SessionQoS) {
		t.Helper()
		var gxClient *gx.Client
		if gxResult != 0 {
			pcrf := newFakeGxPCRF(t, gxResult)
			pcrf.ambrBps = ccaAMBR
			t.Cleanup(pcrf.close)
			gxClient = dialGxTestClient(t, pcrf.ts.Addr)
		}
		dp := &spyProvisioner{}
		res, err := attach.Establish(context.Background(), attach.Params{
			IMSI: "001010000000001", APNName: "internet", UEIP: netip.MustParseAddr("10.45.0.5"),
			PeerQoS:           attach.PeerQoS{QCI: 9, MBRUL: 111, MBRDL: 222}, // a Bearer QoS MBR that must not be used
			SubscribedAPNAMBR: subscribed, GxClient: gxClient, FallbackPolicy: fallback,
			Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
		})
		if err != nil {
			t.Fatalf("Establish: %v", err)
		}
		return res, dp.lastRef.QoS
	}
	check := func(t *testing.T, q dataplane.SessionQoS, res *attach.Result, ul, dl uint64, byPCRF bool) {
		t.Helper()
		if ul == 0 && dl == 0 {
			if q.HasMBR || res.APNAMBR != nil {
				t.Fatalf("QoS %+v APNAMBR %+v, want no APN-AMBR", q, res.APNAMBR)
			}
			return
		}
		if !q.HasMBR || q.MBRUL != ul || q.MBRDL != dl || res.APNAMBR == nil || res.APNAMBR.UL != ul || res.APNAMBR.DL != dl || res.APNAMBRByPCRF != byPCRF {
			t.Fatalf("QoS %+v APNAMBR %+v byPCRF %v, want %d/%d byPCRF %v", q, res.APNAMBR, res.APNAMBRByPCRF, ul, dl, byPCRF)
		}
	}
	t.Run("subscribed, no Gx", func(t *testing.T) {
		res, q := run(t, 0, nil, nil, sub)
		check(t, q, res, 4000, 8000, false)
	})
	t.Run("none at all", func(t *testing.T) {
		res, q := run(t, 0, nil, nil, nil)
		check(t, q, res, 0, 0, false)
	})
	t.Run("Gx keeps subscribed", func(t *testing.T) {
		res, q := run(t, 2001, nil, nil, sub)
		check(t, q, res, 4000, 8000, false)
	})
	t.Run("PCRF authorizes another", func(t *testing.T) {
		res, q := run(t, 2001, &[2]uint32{1000000, 3000000}, nil, sub)
		check(t, q, res, 1000, 3000, true)
	})
	t.Run("PCRF repeats subscribed", func(t *testing.T) {
		res, q := run(t, 2001, &[2]uint32{4000000, 8000000}, nil, sub)
		check(t, q, res, 4000, 8000, false)
	})
	t.Run("Gx failed, local policy caps", func(t *testing.T) {
		res, q := run(t, 5012, nil, &policy.FallbackPolicy{AMBR: policy.AMBR{UL: 2000, DL: 20000}}, sub)
		check(t, q, res, 2000, 8000, false)
	})
}
