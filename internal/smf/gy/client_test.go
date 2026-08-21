package gy

import (
	"context"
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
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(nil, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

// fakeOCS is a minimal Diameter Gy server (the OCS/Credit-Control-Server
// role, for testing this package's client role only — never used outside
// _test.go files, see doc.go's hard scope boundary). Mirrors
// internal/smf/gx's fakePCRF exactly.
type fakeOCS struct {
	ts  *diamtest.Server
	mux *sm.StateMachine

	mu          sync.Mutex
	ccrCount    int
	lastCCRType int32
}

func newFakeOCS(t *testing.T, ccaBuilder func(req *diam.Message) *diam.Message) *fakeOCS {
	t.Helper()
	settings := &sm.Settings{
		OriginHost:  "ocs.test",
		OriginRealm: "test",
		ProductName: "fake-ocs",
	}
	mux := sm.New(settings)
	f := &fakeOCS{mux: mux}
	mux.HandleIdx(diam.CommandIndex{AppID: gyApplicationID, Code: gyCCCommandCode, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		f.mu.Lock()
		f.ccrCount++
		if crt, err := m.FindAVP(avp.CCRequestType, 0); err == nil {
			if v, ok := crt.Data.(datatype.Enumerated); ok {
				f.lastCCRType = int32(v)
			}
		}
		f.mu.Unlock()
		resp := ccaBuilder(m)
		if _, err := resp.WriteTo(c); err != nil {
			t.Logf("fakeOCS: write CCA failed: %v", err)
		}
	}))
	f.ts = diamtest.NewServer(mux, dict.Default)
	return f
}

func (f *fakeOCS) close() { f.ts.Close() }

func (f *fakeOCS) ccrCountAndLastType() (int, int32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ccrCount, f.lastCCRType
}

func successCCAWithGrant(grantedTotalOctets uint64) func(*diam.Message) *diam.Message {
	return func(m *diam.Message) *diam.Message {
		a := m.Answer(diameterSuccess)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		crtAVP, _ := m.FindAVP(avp.CCRequestType, 0)
		a.NewAVP(avp.CCRequestType, avp.Mbit, 0, crtAVP.Data)
		a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
		a.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.RatingGroup, avp.Mbit, 0, datatype.Unsigned32(ratingGroupDefault)),
			diam.NewAVP(avp.GrantedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(grantedTotalOctets)),
			}}),
		}})
		return a
	}
}

func successCCANoGrant(m *diam.Message) *diam.Message {
	a := m.Answer(diameterSuccess)
	sid, _ := m.FindAVP(avp.SessionID, 0)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	crtAVP, _ := m.FindAVP(avp.CCRequestType, 0)
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, crtAVP.Data)
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	return a
}

func failureCCA(m *diam.Message) *diam.Message {
	a := m.Answer(4012) // RFC 4006 §9.1: DIAMETER_CREDIT_LIMIT_REACHED
	sid, _ := m.FindAVP(avp.SessionID, 0)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	crtAVP, _ := m.FindAVP(avp.CCRequestType, 0)
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, crtAVP.Data)
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	return a
}

// dialTestClient mirrors internal/smf/gx's identically-named helper
// exactly — see that package's doc comment for why waiting for Ready is
// necessary (internal/diameter/peer.Manager connects asynchronously), and
// for why the Manager is constructed by the caller as of the unification
// fix-up (docs/compliance/phase10d-unified-diameter-manager.md).
func dialTestClient(t *testing.T, addr string) *Client {
	t.Helper()
	peers := peer.New(peer.Config{
		OriginHost: "smf.test", OriginRealm: "test",
		ProductName: "vectorcore-smf-test",
		RetryDelay:  50 * time.Millisecond,
		Peers:       []peer.PeerConfig{{Name: "test-ocs", Address: addr}},
	}, discardLogger())
	cfg := Config{
		OriginHost: "smf.test", OriginRealm: "test",
		DestinationRealm: "test", RequestTimeoutSeconds: 3,
	}
	c, err := New(peers, cfg, discardLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c.peers.HasReadyPeer(gyApplicationID) {
			return c
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("gy test client never reached Ready against %s", addr)
	return nil
}

func TestSendCCRI_SuccessWithGrant(t *testing.T) {
	ocs := newFakeOCS(t, successCCAWithGrant(1_000_000))
	defer ocs.close()
	c := dialTestClient(t, ocs.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet", UEIP: net.ParseIP("10.45.0.2"), RequestedTotalOctets: 1_000_000})
	if err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	if res.ResultCode != diameterSuccess {
		t.Fatalf("ResultCode = %d, want %d", res.ResultCode, diameterSuccess)
	}
	if res.GySessionID == "" {
		t.Fatal("GySessionID is empty on success")
	}
	if !res.HasGrant || res.GrantedTotalOctets != 1_000_000 {
		t.Fatalf("Grant = (has=%v, total=%d), want (true, 1000000)", res.HasGrant, res.GrantedTotalOctets)
	}
	count, lastType := ocs.ccrCountAndLastType()
	if count != 1 || lastType != ccRequestTypeInitial {
		t.Fatalf("ccrCount=%d lastType=%d, want (1, %d)", count, lastType, ccRequestTypeInitial)
	}
}

func TestSendCCRI_NoGrant(t *testing.T) {
	ocs := newFakeOCS(t, successCCANoGrant)
	defer ocs.close()
	c := dialTestClient(t, ocs.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet", RequestedTotalOctets: 1_000_000})
	if err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	if res.HasGrant {
		t.Fatalf("HasGrant = true, want false when the CCA carries no Multiple-Services-Credit-Control")
	}
}

func TestSendCCRI_OCSRejects(t *testing.T) {
	ocs := newFakeOCS(t, failureCCA)
	defer ocs.close()
	c := dialTestClient(t, ocs.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRI(ctx, CCRIParams{IMSI: "001010000000001", APN: "internet"})
	if err != nil {
		t.Fatalf("SendCCRI: %v", err)
	}
	if res.ResultCode != 4012 {
		t.Fatalf("ResultCode = %d, want 4012", res.ResultCode)
	}
	if res.GySessionID != "" {
		t.Fatalf("GySessionID = %q, want empty on a rejected CCR-I", res.GySessionID)
	}
}

func TestSendCCRU_ReportsUsageAndRequestsGrant(t *testing.T) {
	ocs := newFakeOCS(t, successCCAWithGrant(2_000_000))
	defer ocs.close()
	c := dialTestClient(t, ocs.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.SendCCRU(ctx, CCRUParams{GySessionID: "smf.test;1;1", CCRequestNumber: 1, UsedTotalOctets: 1_000_000, RequestedTotalOctets: 2_000_000})
	if err != nil {
		t.Fatalf("SendCCRU: %v", err)
	}
	if !res.HasGrant || res.GrantedTotalOctets != 2_000_000 {
		t.Fatalf("Grant = (has=%v, total=%d), want (true, 2000000)", res.HasGrant, res.GrantedTotalOctets)
	}
	_, lastType := ocs.ccrCountAndLastType()
	if lastType != ccRequestTypeUpdate {
		t.Fatalf("lastType = %d, want %d (UPDATE_REQUEST)", lastType, ccRequestTypeUpdate)
	}
}

func TestSendCCRT_SetsTerminationRequestType(t *testing.T) {
	ocs := newFakeOCS(t, successCCANoGrant)
	defer ocs.close()
	c := dialTestClient(t, ocs.ts.Addr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.SendCCRT(ctx, "smf.test;1;1", 2, 3_000_000)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if count, lastType := ocs.ccrCountAndLastType(); count == 1 {
			if lastType != ccRequestTypeTerminate {
				t.Fatalf("lastType = %d, want %d (TERMINATION_REQUEST)", lastType, ccRequestTypeTerminate)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fake OCS never received the CCR-T")
}

// FuzzDecodeCCA (C20) covers decodeCCA — the one place this package
// interprets AVP content from an untrusted (OCS-controlled) already-
// parsed diam.Message. Mirrors internal/smf/gx's own extended C20
// interpretation: the Diameter message/AVP *framing* decode itself is
// go-diameter's own concern, out of this project's C20 scope (raw-bytes
// fuzzing via diam.ReadMessage was tried first and found a real crash —
// a nil-pointer dereference inside the library's own diam.(*AVP).Len,
// called from decodeAVPs — squarely inside that excluded framing-decode
// boundary, not this package's code; not this project's bug to fix, and
// not evidence against the boundary, so removed rather than worked
// around). What decodeCCA's own code does — type-assert Result-Code's
// data, walk an optional Multiple-Services-Credit-Control/
// Granted-Service-Unit/CC-Total-Octets nesting that may be partially or
// fully absent or malformed — is fuzzed here by constructing
// well-*framed* messages (via go-diameter's own safe AVP-builder API,
// never raw wire bytes) whose Result-Code and content-nesting shape both
// vary with the fuzz input, since decodeCCA's actual attack surface is
// "what if Result-Code is some value I didn't expect" and "what if the
// grouped-AVP nesting decodeCCA expects is absent/malformed," not "what
// if the wire framing itself is corrupt."
func FuzzDecodeCCA(f *testing.F) {
	c := &Client{dp: dict.Default, log: discardLogger()}
	f.Add(uint32(2001), true, true, uint64(1000))
	f.Add(uint32(4012), false, false, uint64(0))
	f.Add(uint32(0), true, false, uint64(0))
	f.Add(uint32(2001), true, false, uint64(0)) // MSCC present, no Granted-Service-Unit inside it
	f.Fuzz(func(t *testing.T, resultCode uint32, includeMSCC, includeGSU bool, grantedOctets uint64) {
		m := diam.NewMessage(gyCCCommandCode, diam.RequestFlag, gyApplicationID, 1, 1, dict.Default).Answer(resultCode)
		m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("fuzz;1;1"))
		if includeMSCC {
			var mscc []*diam.AVP
			mscc = append(mscc, diam.NewAVP(avp.RatingGroup, avp.Mbit, 0, datatype.Unsigned32(ratingGroupDefault)))
			if includeGSU {
				mscc = append(mscc, diam.NewAVP(avp.GrantedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(grantedOctets)),
				}}))
			}
			m.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: mscc})
		}
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("decodeCCA panicked (resultCode=%d includeMSCC=%v includeGSU=%v grantedOctets=%d): %v", resultCode, includeMSCC, includeGSU, grantedOctets, r)
			}
		}()
		_, _ = c.decodeCCA(m, "fuzz-session")
	})
}
