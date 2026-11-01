package gtpc_test

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/session"
)

// oldPeerIP is where the access being left lives in these tests: its
// Sender F-TEID carries this address, so the SMF's Delete Bearer Request
// goes to oldPeerIP:2123 (C3 — the peer's address comes from its F-TEID).
var oldPeerIP = netip.MustParseAddr("127.0.0.2")

// fakeOldPeer listens on oldPeerIP:2123 and answers every Delete Bearer
// Request with Request Accepted (or not at all, if silent).
type fakeOldPeer struct {
	conn *net.UDPConn
	got  chan []byte
}

func newFakeOldPeer(t *testing.T, silent bool) *fakeOldPeer {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: oldPeerIP.AsSlice(), Port: 2123})
	if err != nil {
		t.Skipf("cannot bind %s:2123: %v", oldPeerIP, err)
	}
	p := &fakeOldPeer{conn: c, got: make(chan []byte, 4)}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			raw := append([]byte(nil), buf[:n]...)
			p.got <- raw
			if silent {
				continue
			}
			hdr, _, err := message.Parse(raw)
			if err != nil {
				continue
			}
			resp, _ := message.Marshal(message.Header{
				Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteBearerResponse,
				TEID: 0x5150, SequenceNumber: hdr.SequenceNumber,
			}, []*ie.IE{ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)})
			_, _ = c.WriteToUDP(resp, from)
		}
	}()
	return p
}

func (p *fakeOldPeer) next(t *testing.T, wait time.Duration) []byte {
	t.Helper()
	select {
	case raw := <-p.got:
		return raw
	case <-time.After(wait):
		return nil
	}
}

// csReq builds a Create Session Request from a peer at peerIP (control
// TEID peerTEID, user-plane TEID peerUTEID in the Bearer Context, instance
// 2), optionally with an Indication IE carrying indication.
func csReq(seq uint32, imsi, apn string, peerIP netip.Addr, peerIFType, peerUIFType uint8, peerTEID, peerUTEID uint32, ebi, ratType uint8, indication []byte) []byte {
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, SequenceNumber: seq}
	ies := []*ie.IE{
		ie.NewIMSI(imsi),
		ie.NewRATType(ratType),
		ie.NewFTEID(0, peerIFType, peerTEID, peerIP),
		ie.NewAPN(apn),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(ebi), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0), ie.NewFTEID(2, peerUIFType, peerUTEID, peerIP)),
	}
	if indication != nil {
		ies = append(ies, &ie.IE{Type: ie.TypeIndication, Value: indication})
	}
	raw, _ := message.Marshal(h, ies)
	return raw
}

// hiIndication is an Indication IE value with HI set: TS 29.274 Figure
// 8.12-1 octet 5 bit 6.
var hiIndication = []byte{0x20, 0x00, 0x00}

type acceptedSession struct {
	ueIP       netip.Addr
	chargingID uint32
	upfTEID    uint32
}

func accept(t *testing.T, s *testServer, raw []byte) acceptedSession {
	t.Helper()
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Create Session cause = %d, want accepted", cause)
	}
	paa, err := ie.FindFirst(ies, ie.TypePAA).PAAValue()
	if err != nil {
		t.Fatalf("PAA: %v", err)
	}
	children, _ := ie.FindFirst(ies, ie.TypeBearerContext).ChildIEs()
	var a acceptedSession
	a.ueIP = paa.IPv4
	if c := ie.FindFirst(children, ie.TypeChargingID); c != nil {
		a.chargingID, _ = c.ChargingIDValue()
	}
	if f := ie.FindInstance(children, ie.TypeFTEID, 2); f != nil {
		v, _ := f.FTEIDValue()
		a.upfTEID = v.TEID
	}
	return a
}

// checkHandoverDeleteBearer checks the SMF's Delete Bearer Request to the
// old access: header TEID = the old peer's control TEID (C4), LBI at
// instance 0 = the old default EBI, Cause = cause (TS 29.274 Table
// 7.2.9.2-1).
func checkHandoverDeleteBearer(t *testing.T, raw []byte, wantTEID uint32, wantLBI, wantCause uint8) {
	t.Helper()
	if raw == nil {
		t.Fatal("old access peer received no Delete Bearer Request")
	}
	hdr, ies, err := message.Parse(raw)
	if err != nil {
		t.Fatalf("Parse Delete Bearer Request: %v", err)
	}
	if hdr.MessageType != message.MsgTypeDeleteBearerRequest || hdr.TEID != wantTEID {
		t.Fatalf("message type %d, header TEID %#x; want Delete Bearer Request to TEID %#x", hdr.MessageType, hdr.TEID, wantTEID)
	}
	lbi := ie.FindInstance(ies, ie.TypeEBI, 0)
	if lbi == nil {
		t.Fatal("Delete Bearer Request has no LBI (EBI instance 0)")
	}
	if v, _ := lbi.EBIValue(); v != wantLBI {
		t.Fatalf("LBI = %d, want %d", v, wantLBI)
	}
	if ie.FindInstance(ies, ie.TypeEBI, 1) != nil {
		t.Fatal("Delete Bearer Request carries EPS Bearer IDs (instance 1) for a PDN release")
	}
	if c, _ := ie.FindFirst(ies, ie.TypeCause).CauseValue(); c != wantCause {
		t.Fatalf("Cause = %d, want %d", c, wantCause)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func onlySession(t *testing.T, s *testServer) *session.Session {
	t.Helper()
	all := s.handler.Sessions().All()
	if len(all) != 1 {
		t.Fatalf("sessions = %d, want 1", len(all))
	}
	return all[0]
}

// TestHandover_S2bToS5S8 (audit M-2, VoWiFi → VoLTE; TS 23.402 §8.6.1.1):
// the UE keeps its IP and Charging Id, the user plane switches within the
// same PFCP session, and the ePDG gets a Delete Bearer Request for the
// whole S2b PDN connection with Cause "Access changed from Non-3GPP to
// 3GPP"; afterwards the S5/S8 session is the only one, and releasing it
// releases the PDN connection.
func TestHandover_S2bToS5S8(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dp, true, false)
	epdg := newFakeOldPeer(t, false)
	const imsi = "001010000000001"

	wifi := accept(t, s, csReq(1, imsi, "ims", oldPeerIP, ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, nil))
	sgwIP := netip.MustParseAddr("10.1.1.1")
	lte := accept(t, s, csReq(2, imsi, "ims", sgwIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 6, ie.RATTypeEUTRAN, hiIndication))

	if lte.ueIP != wifi.ueIP {
		t.Fatalf("UE IP after handover = %s, want the preserved %s", lte.ueIP, wifi.ueIP)
	}
	if lte.chargingID == 0 || lte.chargingID != wifi.chargingID {
		t.Fatalf("Charging Id after handover = %d, want the preserved %d", lte.chargingID, wifi.chargingID)
	}
	sw := dp.Switches()
	if len(sw) != 1 {
		t.Fatalf("SwitchAccessLeg calls = %d, want 1", len(sw))
	}
	if sw[0].PeerUplinkFTEID != (dataplane.FTEID{TEID: 0x6601, IPv4: sgwIP}) || sw[0].FromUplinkPDRID != 1 {
		t.Fatalf("switch = %+v, want downlink to SGW-U 10.1.1.1/0x6601 from uplink PDR 1", sw[0])
	}

	checkHandoverDeleteBearer(t, epdg.next(t, 5*time.Second), 0xE0E0, 5, ie.CauseAccessChangedFromNon3GPPTo3GPP)
	waitFor(t, "the S2b leg to be released", func() bool { return s.handler.Sessions().Len() == 1 })
	if legs := dp.RemovedLegs(); len(legs) != 1 || legs[0].UplinkPDRID != 1 {
		t.Fatalf("RemoveAccessLeg calls = %+v, want the S2b leg's uplink PDR 1", legs)
	}
	sess := onlySession(t, s)
	if sess.AccessType != session.AccessTypeS5S8 || sess.UEIP != wifi.ueIP || sess.UPFProvisioned.UplinkPDRID != 5 {
		t.Fatalf("remaining session = %s, %s, uplink PDR %d", sess.AccessType, sess.UEIP, sess.UPFProvisioned.UplinkPDRID)
	}

	// Releasing the S5/S8 session releases the PDN connection: the IP goes
	// back to the pool, so a new attach can get it.
	ds, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: sess.SMFControlTEID, SequenceNumber: 3},
		[]*ie.IE{ie.NewEBI(6)})
	if c, _ := acceptedCause(t, s.sendRecvRaw(t, ds)); c != ie.CauseRequestAccepted {
		t.Fatalf("Delete Session cause = %d", c)
	}
	if n := s.handler.Sessions().Len(); n != 0 {
		t.Fatalf("sessions after Delete Session = %d, want 0", n)
	}
}

// TestHandover_S5S8ToS2b (audit M-2, VoLTE → VoWiFi; TS 23.402 §8.6.2.1):
// the same in the other direction; the SGW gets Cause "RAT changed from
// 3GPP to Non-3GPP", and the S2b response carries the preserved Charging
// Id (step C.1).
func TestHandover_S5S8ToS2b(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dp, true, false)
	sgw := newFakeOldPeer(t, false)
	const imsi = "001010000000002"

	lte := accept(t, s, csReq(1, imsi, "ims", oldPeerIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 5, ie.RATTypeEUTRAN, nil))
	epdgIP := netip.MustParseAddr("10.1.1.1")
	wifi := accept(t, s, csReq(2, imsi, "ims", epdgIP, ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, hiIndication))

	if wifi.ueIP != lte.ueIP || wifi.chargingID != lte.chargingID {
		t.Fatalf("after handover IP %s / Charging Id %d, want preserved %s / %d", wifi.ueIP, wifi.chargingID, lte.ueIP, lte.chargingID)
	}
	if sw := dp.Switches(); len(sw) != 1 || sw[0].PeerUplinkFTEID != (dataplane.FTEID{TEID: 0x5501, IPv4: epdgIP}) {
		t.Fatalf("switch = %+v, want downlink to the ePDG 10.1.1.1/0x5501", sw)
	}
	checkHandoverDeleteBearer(t, sgw.next(t, 5*time.Second), 0x5050, 5, ie.CauseRATChangedFrom3GPPToNon3GPP)
	waitFor(t, "the S5/S8 leg to be released", func() bool { return s.handler.Sessions().Len() == 1 })
	if sess := onlySession(t, s); sess.AccessType != session.AccessTypeS2B || sess.UEIP != lte.ueIP {
		t.Fatalf("remaining session = %s, %s", sess.AccessType, sess.UEIP)
	}
}

// TestHandover_NoSourceIsInitialAttach: HI with no PDN connection for the
// APN on another access is an ordinary attach (TS 23.402 §8.2.1.1 step 8).
func TestHandover_NoSourceIsInitialAttach(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dp, true, false)
	accept(t, s, csReq(1, "001010000000003", "ims", netip.MustParseAddr("10.1.1.1"), ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 5, ie.RATTypeEUTRAN, hiIndication))
	if n := len(dp.Switches()); n != 0 {
		t.Fatalf("SwitchAccessLeg calls = %d, want 0", n)
	}
	if n := s.handler.Sessions().Len(); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
}

// TestHandover_RequiresHI: without HI, a Create Session Request for an
// APN the UE already uses on the other access is a second, separate PDN
// connection (simultaneous access stays allowed) — including the
// Indication value vectorcore-ePDG sent before its fix (00 00 02, octet 7
// bit 2 = ISRAU, not HI).
func TestHandover_RequiresHI(t *testing.T) {
	for name, ind := range map[string][]byte{"no Indication": nil, "ISRAU only (old ePDG encoding)": {0x00, 0x00, 0x02}} {
		t.Run(name, func(t *testing.T) {
			dp := dataplane.NewStubProvisioner(testUPFAddr)
			s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dp, true, false)
			const imsi = "001010000000004"
			a := accept(t, s, csReq(1, imsi, "ims", netip.MustParseAddr("10.1.1.2"), ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 5, ie.RATTypeEUTRAN, nil))
			b := accept(t, s, csReq(2, imsi, "ims", netip.MustParseAddr("10.1.1.1"), ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, ind))
			if a.ueIP == b.ueIP || len(dp.Switches()) != 0 || s.handler.Sessions().Len() != 2 {
				t.Fatalf("got a handover (IPs %s/%s, switches %d, sessions %d), want two separate PDN connections", a.ueIP, b.ueIP, len(dp.Switches()), s.handler.Sessions().Len())
			}
		})
	}
}

// TestHandover_OldPeerSilent: if the old access never answers the Delete
// Bearer Request, the old leg is still released locally once the request
// times out (T3/N3), and the PDN connection stays on the new access.
func TestHandover_OldPeerSilent(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dp, true, false)
	epdg := newFakeOldPeer(t, true)
	const imsi = "001010000000005"
	wifi := accept(t, s, csReq(1, imsi, "ims", oldPeerIP, ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, nil))
	accept(t, s, csReq(2, imsi, "ims", netip.MustParseAddr("10.1.1.1"), ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 6, ie.RATTypeEUTRAN, hiIndication))
	first := epdg.next(t, 5*time.Second)
	if first == nil {
		t.Fatal("no Delete Bearer Request sent")
	}
	waitFor(t, "the old leg to be released after the request timed out", func() bool { return s.handler.Sessions().Len() == 1 })
	if sess := onlySession(t, s); sess.AccessType != session.AccessTypeS5S8 || sess.UEIP != wifi.ueIP {
		t.Fatalf("remaining session = %s, %s", sess.AccessType, sess.UEIP)
	}
	// Retransmissions of the same request (TS 29.274 §7.6) were identical.
	if again := epdg.next(t, 10*time.Millisecond); again != nil && !bytes.Equal(again, first) {
		t.Fatal("retransmitted Delete Bearer Request differs from the original")
	}
}
