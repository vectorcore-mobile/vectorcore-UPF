package gtpc_test

import (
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
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/session"
)

// Audit M-3/M-15 at attach: the Create Session Request's APN-AMBR, the
// PCRF's in the CCA-I, the Create Session Response's APN-AMBR, and the
// CCA-I's PCC rules bound to a dedicated bearer after the response —
// through a real gx.Client against a fake PCRF.

// TS 29.212 §5.1 (Gx Application-Id 16777238, vendor 10415), RFC 4006
// §3.1 (Credit-Control command code 272); §5.3.4/§5.3.16 grouped AVP
// codes as in internal/smf/gx's mapping.go.
const (
	gxAppIDTest     = 16777238
	gxCCCodeTest    = 272
	gxVendorTest    = 10415
	avpRuleInstall  = 1001
	avpRuleDef      = 1003
	avpRuleName     = 1005
	avpFlowInfo     = 1058
	avpFlowDesc     = 507
	avpFlowDir      = 1080
	avpPrecedence   = 1010
	avpQoSInfo      = 1016
	avpQCI          = 1028
	avpMBRUL        = 516
	avpMBRDL        = 515
	avpGBRUL        = 1026
	avpGBRDL        = 1025
	avpARP          = 1034
	avpPL           = 1046
	avpAPNAMBRULGx  = 1041
	avpAPNAMBRDLGx  = 1040
	ccRequestTypeGx = 1 // RFC 4006 §8.3 INITIAL_REQUEST
)

// newFakePCRF answers CCR-I with success, one GBR voice rule, and an
// authorized APN-AMBR of 3 Mbps up / 9 Mbps down.
func newFakePCRF(t *testing.T) string { return newFakePCRFWith(t, 0, 0) }

// newFakePCRFWith is newFakePCRF arming RAT_CHANGE (TS 29.212 §5.3.7
// "RAT_CHANGE (2)", Event-Trigger AVP code 1006) on the CCA-I and
// answering a CCR-U with an APN-AMBR of updUL/updDL bps, when non-zero.
func newFakePCRFWith(t *testing.T, updUL, updDL uint32) string {
	t.Helper()
	mux := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", VendorID: gxVendorTest, ProductName: "fake-pcrf"})
	mux.HandleIdx(diam.CommandIndex{AppID: gxAppIDTest, Code: gxCCCodeTest, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		a := m.Answer(2001)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		a.NewAVP(avp.SessionID, avp.Mbit, 0, sid.Data)
		a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
		a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		reqType, _ := m.FindAVP(avp.CCRequestType, 0)
		reqNum, _ := m.FindAVP(avp.CCRequestNumber, 0)
		a.NewAVP(avp.CCRequestType, avp.Mbit, 0, reqType.Data)
		a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, reqNum.Data)
		v := uint32(gxVendorTest)
		if reqType.Data.(datatype.Enumerated) != ccRequestTypeGx {
			if updUL != 0 {
				a.NewAVP(avpQoSInfo, avp.Mbit|avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avpAPNAMBRULGx, avp.Vbit, v, datatype.Unsigned32(updUL)),
					diam.NewAVP(avpAPNAMBRDLGx, avp.Vbit, v, datatype.Unsigned32(updDL)),
				}})
			}
			_, _ = a.WriteTo(c)
			return
		}
		if updUL != 0 {
			a.NewAVP(1006, avp.Mbit|avp.Vbit, v, datatype.Enumerated(2))
		}
		a.NewAVP(avpRuleInstall, avp.Mbit|avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpRuleDef, avp.Mbit|avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpRuleName, avp.Mbit|avp.Vbit, v, datatype.OctetString("voice")),
				diam.NewAVP(avpFlowInfo, avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avpFlowDesc, avp.Mbit|avp.Vbit, v, datatype.OctetString("permit out 17 from any 5060 to assigned")),
					diam.NewAVP(avpFlowDir, avp.Vbit, v, datatype.Enumerated(3)),
				}}),
				diam.NewAVP(avpPrecedence, avp.Mbit|avp.Vbit, v, datatype.Unsigned32(10)),
				diam.NewAVP(avpQoSInfo, avp.Mbit|avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avpQCI, avp.Mbit|avp.Vbit, v, datatype.Enumerated(1)),
					diam.NewAVP(avpMBRUL, avp.Mbit|avp.Vbit, v, datatype.Unsigned32(128000)),
					diam.NewAVP(avpMBRDL, avp.Mbit|avp.Vbit, v, datatype.Unsigned32(128000)),
					diam.NewAVP(avpGBRUL, avp.Mbit|avp.Vbit, v, datatype.Unsigned32(64000)),
					diam.NewAVP(avpGBRDL, avp.Mbit|avp.Vbit, v, datatype.Unsigned32(64000)),
					diam.NewAVP(avpARP, avp.Mbit|avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
						diam.NewAVP(avpPL, avp.Mbit|avp.Vbit, v, datatype.Unsigned32(2)),
					}}),
				}}),
			}}),
		}})
		a.NewAVP(avpQoSInfo, avp.Mbit|avp.Vbit, v, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpAPNAMBRULGx, avp.Vbit, v, datatype.Unsigned32(3000000)),
			diam.NewAVP(avpAPNAMBRDLGx, avp.Vbit, v, datatype.Unsigned32(9000000)),
		}})
		_, _ = a.WriteTo(c)
	}))
	ts := diamtest.NewServer(mux, dict.Default)
	t.Cleanup(ts.Close)
	return ts.Addr
}

func newGxClientFor(t *testing.T, addr string) *gx.Client {
	t.Helper()
	peers := peer.New(peer.Config{OriginHost: "smf.test", OriginRealm: "test", VendorID: gxVendorTest, ProductName: "vectorcore-smf-test",
		RetryDelay: 50 * time.Millisecond, Peers: []peer.PeerConfig{{Name: "pcrf", Address: addr}}}, discardLogger())
	c, err := gx.New(peers, gx.Config{OriginHost: "smf.test", OriginRealm: "test", DestinationRealm: "test", RequestTimeoutSeconds: 3}, nil, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = peers.Start() }()
	t.Cleanup(func() { _ = peers.Close() })
	waitFor(t, "the Gx peer", func() bool { return peers.HasReadyPeer(gxAppIDTest) })
	return c
}

// csReqWithAMBR is csReq from the fake bearer SGW with an APN-AMBR IE (TS
// 29.274 Table 7.2.1-1, instance 0) of ul/dl kbps.
func csReqWithAMBR(t *testing.T, seq uint32, imsi string, ul, dl uint32) []byte {
	t.Helper()
	hdr, ies, err := message.Parse(csReq(seq, imsi, "ims", bearerSGWIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x77, 0x6601, 5, ie.RATTypeEUTRAN, nil))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := message.Marshal(hdr, append(ies, ie.NewAMBR(ul, dl)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func responseAMBR(t *testing.T, ies []*ie.IE) (ul, dl uint32, ok bool) {
	t.Helper()
	a := ie.FindFirst(ies, ie.TypeAMBR)
	if a == nil {
		return 0, 0, false
	}
	ul, dl, err := a.AMBRValue()
	if err != nil {
		t.Fatal(err)
	}
	return ul, dl, true
}

// TestCreateSession_SubscribedAPNAMBR: without Gx the Create Session
// Request's APN-AMBR is enforced (the session QER's MBR) and, not modified
// by a PCRF, not returned (Table 7.2.2-1). Before audit M-3 it was
// ignored.
func TestCreateSession_SubscribedAPNAMBR(t *testing.T) {
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, stub, false, false)
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, csReqWithAMBR(t, 1, "001010000000301", 4000, 8000)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause %d", cause)
	}
	if _, _, ok := responseAMBR(t, ies); ok {
		t.Fatal("APN-AMBR returned although no PCRF modified it")
	}
	p := stub.Provisions()
	if len(p) != 1 || !p[0].QoS.HasMBR || p[0].QoS.MBRUL != 4000 || p[0].QoS.MBRDL != 8000 {
		t.Fatalf("provisioned QoS %+v, want the APN-AMBR 4000/8000", p)
	}
	live, _ := s.handler.Sessions().Get("001010000000301", session.AccessTypeS5S8, 5)
	if cur, _ := s.handler.Sessions().APNAMBR(live); cur == nil || cur.UL != 4000 {
		t.Fatalf("session APN-AMBR %+v", cur)
	}
}

// TestCreateSession_PCRFAPNAMBRAndRules: the PCRF's APN-AMBR is enforced
// and returned in the Create Session Response; the CCA-I's GBR rule gets a
// dedicated bearer right after the response (audit M-15's initial-attach
// path).
func TestCreateSession_PCRFAPNAMBRAndRules(t *testing.T) {
	sgw := newFakeBearerSGW(t)
	pcrf := newFakePCRF(t)
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, stub, false, false)
	s.handler.SetGxClient(newGxClientFor(t, pcrf))

	cause, ies := acceptedCause(t, s.sendRecvRaw(t, csReqWithAMBR(t, 1, "001010000000302", 4000, 8000)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause %d", cause)
	}
	if ul, dl, ok := responseAMBR(t, ies); !ok || ul != 3000 || dl != 9000 {
		t.Fatalf("response APN-AMBR %d/%d (%v), want the PCRF's 3000/9000", ul, dl, ok)
	}
	if p := stub.Provisions(); !p[0].QoS.HasMBR || p[0].QoS.MBRUL != 3000 || p[0].QoS.MBRDL != 9000 {
		t.Fatalf("provisioned QoS %+v, want 3000/9000", p[0].QoS)
	}
	// The live session (onlySession returns All()'s copy).
	sess, ok := s.handler.Sessions().Get("001010000000302", session.AccessTypeS5S8, 5)
	if !ok {
		t.Fatal("session not found")
	}
	waitFor(t, "the dedicated bearer", func() bool { return len(s.handler.Sessions().DedicatedBearers(sess)) == 1 })
	cb := sgw.requests(message.MsgTypeCreateBearerRequest)
	if len(cb) != 1 || cb[0].bcs[0].qos.QCI != 1 || cb[0].bcs[0].qos.GBRUL != 64 || cb[0].bcs[0].tft.Filters[0].RemotePortLo != 5060 {
		t.Fatalf("Create Bearer Requests %+v", cb)
	}
	if rules, _ := s.handler.Sessions().PCCRules(sess); len(rules) != 1 || rules[0].Name != "voice" {
		t.Fatalf("PCC rules %+v", rules)
	}
}

// TestCreateSession_CollisionWithDedicatedBearerNotRecreated: a Create
// Session Request on a dedicated bearer's EBI releases that bearer only
// (TS 29.274 §7.2.1) and its rules are not bound again until they change.
func TestCreateSession_CollisionWithDedicatedBearerNotRecreated(t *testing.T) {
	f := newBindingFixture(t)
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}})
	waitFor(t, "the bearer", func() bool { return len(f.bearers()) == 1 })
	f.settle(t)
	cause, _ := acceptedCause(t, f.s.sendRecvRaw(t, buildCSReqEBI(2, f.sess.IMSI, "ims", ie.PDNTypeIPv4, 0xAAAA0002, ie.IFTypeS5S8CSGW, 6)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("cause %d", cause)
	}
	waitFor(t, "the collided bearer's release", func() bool { return len(f.bearers()) == 0 && len(f.stub.Bearers()) == 0 })
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{{Name: "charging-only"}}}) // unrelated change: a binding pass
	f.settle(t)
	time.Sleep(200 * time.Millisecond)
	if n := f.sgw.count(message.MsgTypeCreateBearerRequest); n != 1 {
		t.Fatalf("%d Create Bearer Requests, want 1 (not recreated)", n)
	}
}

// TestHandover_PCRFAPNAMBRInResponse (audit M-3): an APN-AMBR the PCRF
// changes in the handover's CCA-U is returned in the handover Create
// Session Response (TS 29.274 Table 7.2.2-1) and applied to the UPF's
// APN-AMBR QER, with no Update Bearer Request to the new access.
func TestHandover_PCRFAPNAMBRInResponse(t *testing.T) {
	sgw := newFakeBearerSGW(t)
	newFakeOldPeer(t, false)
	pcrf := newFakePCRFWith(t, 5000000, 6000000)
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, stub, true, false)
	s.handler.SetGxClient(newGxClientFor(t, pcrf))
	const imsi = "001010000000303"
	accept(t, s, csReq(1, imsi, "ims", oldPeerIP, ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, nil))
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, csReq(2, imsi, "ims", bearerSGWIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x77, 0x6601, 6, ie.RATTypeEUTRAN, hiIndication)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("handover cause %d", cause)
	}
	if ul, dl, ok := responseAMBR(t, ies); !ok || ul != 5000 || dl != 6000 {
		t.Fatalf("handover response APN-AMBR %d/%d (%v), want 5000/6000", ul, dl, ok)
	}
	u := stub.APNAMBRUpdates()
	if len(u) != 1 || u[0].MBRUL != 5000 || u[0].MBRDL != 6000 {
		t.Fatalf("UPF APN-AMBR updates %+v", u)
	}
	lte, _ := s.handler.Sessions().Get(imsi, session.AccessTypeS5S8, 6)
	waitFor(t, "the voice bearer on S5/S8", func() bool { return len(s.handler.Sessions().DedicatedBearers(lte)) == 1 })
	if n := sgw.count(message.MsgTypeUpdateBearerRequest); n != 0 {
		t.Fatalf("%d Update Bearer Requests, want 0 (the response carried the APN-AMBR)", n)
	}
	if cur, want := s.handler.Sessions().APNAMBR(lte); cur == nil || cur.UL != 5000 || want != nil {
		t.Fatalf("session APN-AMBR %+v want %+v", cur, want)
	}
}
