package gtpc_test

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/session"
)

// Audit M-1: Modify Bearer Request handling, TS 29.274 Rel-15 §7.2.7/§7.2.8
// (docs/compliance/m1-modify-bearer.md).

var (
	oldSGWIP = netip.MustParseAddr("10.1.1.1")
	newSGWIP = netip.MustParseAddr("10.3.3.3")
	// localIP is where this test's packets come from.
	localIP = netip.MustParseAddr("127.0.0.1")
)

type m1Session struct {
	smfTEID uint32
	sess    *session.Session
	dp      *dataplane.StubProvisioner
	s       *testServer
}

// m1Attach establishes an S5/S8 session (EBI 5, SGW-C TEID 0xAAAA0001 and
// SGW-U TEID 0xBBBB0001 at 10.1.1.1, MSISDN 15551234567).
func m1Attach(t *testing.T) m1Session {
	t.Helper()
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dp)
	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, SequenceNumber: 1}
	raw, _ := message.Marshal(h, []*ie.IE{
		ie.NewIMSI("001010000000001"),
		ie.NewMSISDN("15551234567"),
		ie.NewRATType(ie.RATTypeEUTRAN),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xAAAA0001, oldSGWIP),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0), ie.NewFTEID(2, ie.IFTypeS5S8USGW, 0xBBBB0001, oldSGWIP)),
	})
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, raw))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Create Session cause = %d", cause)
	}
	teid := smfControlTEID(t, ies)
	sess, ok := s.handler.Sessions().GetByTEID(teid)
	if !ok {
		t.Fatal("session not indexed")
	}
	return m1Session{smfTEID: teid, sess: sess, dp: dp, s: s}
}

func (m m1Session) modifyBearer(t *testing.T, seq uint32, ies ...*ie.IE) (message.Header, []*ie.IE) {
	t.Helper()
	raw, err := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: m.smfTEID, SequenceNumber: seq}, ies)
	if err != nil {
		t.Fatal(err)
	}
	h, resp, err := message.Parse(m.s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatalf("Parse Modify Bearer Response: %v", err)
	}
	if h.MessageType != message.MsgTypeModifyBearerResponse || h.SequenceNumber != seq {
		t.Fatalf("response type %d seq %d, want %d seq %d", h.MessageType, h.SequenceNumber, message.MsgTypeModifyBearerResponse, seq)
	}
	return h, resp
}

func (m m1Session) deleteSession(t *testing.T, seq uint32, ies ...*ie.IE) (message.Header, uint8) {
	t.Helper()
	raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: m.smfTEID, SequenceNumber: seq}, ies)
	h, resp, err := message.Parse(m.s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatalf("Parse Delete Session Response: %v", err)
	}
	c, _ := ie.FindFirst(resp, ie.TypeCause).CauseValue()
	return h, c
}

type bcResult struct {
	ebi, cause  uint8
	chargingID  uint32
	hasCharging bool
}

// bearerResults decodes the response's Bearer Contexts at instance inst
// (Table 7.2.8-2/-3: EBI and Cause, both M, instance 0).
func bearerResults(t *testing.T, ies []*ie.IE, inst uint8) []bcResult {
	t.Helper()
	var out []bcResult
	for _, bc := range ies {
		if bc.Type != ie.TypeBearerContext || bc.Instance != inst {
			continue
		}
		children, err := bc.ChildIEs()
		if err != nil {
			t.Fatal(err)
		}
		var r bcResult
		e := ie.FindInstance(children, ie.TypeEBI, 0)
		c := ie.FindInstance(children, ie.TypeCause, 0)
		if e == nil || c == nil {
			t.Fatalf("Bearer Context %d without EBI or Cause: %v", inst, children)
		}
		r.ebi, _ = e.EBIValue()
		r.cause, _ = c.CauseValue()
		if ch := ie.FindInstance(children, ie.TypeChargingID, 0); ch != nil {
			r.chargingID, _ = ch.ChargingIDValue()
			r.hasCharging = true
		}
		out = append(out, r)
	}
	return out
}

func messageCause(t *testing.T, ies []*ie.IE) uint8 {
	t.Helper()
	c, err := ie.FindFirst(ies, ie.TypeCause).CauseValue()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestModifyBearer_SGWRelocation: a TAU/handover with SGW change (Table
// 7.2.7-1 Sender F-TEID, Table 7.2.7-2 S5/8-U SGW F-TEID instance 1).
// The downlink moves to the new SGW-U, later signalling goes to the new
// SGW-C, and the response carries Table 7.2.8-1/-2's relocation IEs.
func TestModifyBearer_SGWRelocation(t *testing.T) {
	m := m1Attach(t)
	h, ies := m.modifyBearer(t, 10,
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xCCCC0001, newSGWIP),
		ie.NewBearerContext(0, ie.NewEBI(5),
			// Instance 0 is the S11-only S1 eNodeB F-TEID: must not move the downlink.
			ie.NewFTEID(0, 0, 0xEEEE0001, netip.MustParseAddr("10.9.0.1")),
			ie.NewFTEID(1, ie.IFTypeS5S8USGW, 0xDDDD0001, newSGWIP)),
	)
	if h.TEID != 0xCCCC0001 {
		t.Fatalf("response header TEID %#x, want the new SGW's 0xCCCC0001 (C4)", h.TEID)
	}
	if c := messageCause(t, ies); c != ie.CauseRequestAccepted {
		t.Fatalf("cause %d, want 16", c)
	}
	if msisdn := ie.FindInstance(ies, ie.TypeMSISDN, 0); msisdn == nil {
		t.Fatal("no MSISDN on an SGW relocation (Table 7.2.8-1)")
	} else if v, _ := msisdn.MSISDNValue(); v != "15551234567" {
		t.Fatalf("MSISDN %q", v)
	}
	res := bearerResults(t, ies, 0)
	if len(res) != 1 || res[0].ebi != 5 || res[0].cause != ie.CauseRequestAccepted || !res[0].hasCharging || res[0].chargingID != m.sess.ChargingID {
		t.Fatalf("Bearer Contexts modified %+v, want EBI 5 accepted with Charging ID %d", res, m.sess.ChargingID)
	}

	ups := m.dp.DownlinkPeerUpdates()
	if len(ups) != 1 || ups[0].Default == nil || *ups[0].Default != (dataplane.FTEID{TEID: 0xDDDD0001, IPv4: newSGWIP}) || ups[0].Dedicated != nil || ups[0].SEID != m.sess.UPFProvisioned.SEID {
		t.Fatalf("downlink updates %+v, want the default bearer to 0xDDDD0001@%s", ups, newSGWIP)
	}
	mgr := m.s.handler.Sessions()
	if got := mgr.SGWControl(m.sess); got != (session.FTEID{TEID: 0xCCCC0001, IPv4: newSGWIP}) {
		t.Fatalf("SGW control F-TEID %+v after relocation", got)
	}
	if got := mgr.All()[0].SGWUserPlaneFTEID; got != (session.FTEID{TEID: 0xDDDD0001, IPv4: newSGWIP}) {
		t.Fatalf("SGW-U F-TEID %+v after relocation", got)
	}

	// Table 7.2.9.1-1 NOTE 6: the old SGW's Delete Session Request is
	// rejected with "Invalid peer" — by its Sender F-TEID, and (vectorcore-
	// sgw sends none) by its source address — and the session is kept.
	dh, c := m.deleteSession(t, 11, ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xAAAA0001, oldSGWIP))
	if c != ie.CauseInvalidPeer || dh.TEID != 0xAAAA0001 {
		t.Fatalf("old SGW Delete Session (Sender F-TEID): cause %d TEID %#x, want 109 to 0xAAAA0001", c, dh.TEID)
	}
	dh, c = m.deleteSession(t, 12)
	if c != ie.CauseInvalidPeer || dh.TEID != 0 {
		t.Fatalf("Delete Session from %s after relocating to %s: cause %d TEID %#x, want 109 to TEID 0", localIP, newSGWIP, c, dh.TEID)
	}
	if mgr.Len() != 1 {
		t.Fatal("rejected Delete Session released the session")
	}
	// The new SGW's own Sender F-TEID is accepted.
	if _, c := m.deleteSession(t, 13, ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xCCCC0001, newSGWIP)); c != ie.CauseRequestAccepted || mgr.Len() != 0 {
		t.Fatalf("new SGW Delete Session: cause %d, %d sessions left", c, mgr.Len())
	}
}

// After relocating to an SGW at this test's own address, a Delete Session
// with no Sender F-TEID from that address is accepted.
func TestModifyBearer_RelocatedDeleteFromNewSGW(t *testing.T) {
	m := m1Attach(t)
	if _, ies := m.modifyBearer(t, 10, ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xCCCC0002, localIP)); messageCause(t, ies) != ie.CauseRequestAccepted {
		t.Fatal("relocation rejected")
	}
	if h, c := m.deleteSession(t, 11); c != ie.CauseRequestAccepted || h.TEID != 0xCCCC0002 {
		t.Fatalf("Delete Session from the new SGW: cause %d TEID %#x", c, h.TEID)
	}
}

// A session that was never relocated keeps the old behaviour: a Delete
// Session from any address is accepted, and a mismatching Sender F-TEID
// is still "Invalid peer".
func TestDeleteSession_SenderFTEIDChecked(t *testing.T) {
	m := m1Attach(t)
	if _, c := m.deleteSession(t, 10, ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xAAAA0009, oldSGWIP)); c != ie.CauseInvalidPeer {
		t.Fatalf("mismatching Sender F-TEID: cause %d, want 109", c)
	}
	if _, c := m.deleteSession(t, 11, ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xAAAA0001, oldSGWIP)); c != ie.CauseRequestAccepted {
		t.Fatalf("matching Sender F-TEID: cause %d, want 16", c)
	}
}

// TestModifyBearer_VectorcoreSGWShape: what vectorcore-sgw actually sends
// (s5c/client.go buildMBReq) — the MME's S11 Bearer Contexts (EBI + S1
// eNodeB F-TEID at instance 0) and Secondary RAT Usage Data Reports, no
// Sender F-TEID. Nothing moves; the reports are stored.
func TestModifyBearer_VectorcoreSGWShape(t *testing.T) {
	m := m1Attach(t)
	start := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	report := func(irpgw bool, ebi uint8, rat uint8, dl, ul uint64) *ie.IE {
		return ie.NewSecondaryRATUsageDataReport(ie.SecondaryRATUsageReport{IRPGW: irpgw, RATType: rat, EBI: ebi, Start: start, End: start.Add(time.Minute), DL: dl, UL: ul})
	}
	h, ies := m.modifyBearer(t, 10,
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewFTEID(0, 0, 0xEEEE0001, netip.MustParseAddr("10.9.0.1"))),
		report(true, 5, ie.SecondaryRATTypeNR, 4000, 1000),
		report(true, 5, ie.SecondaryRATTypeNR, 6000, 2000),
		report(false, 5, ie.SecondaryRATTypeNR, 1, 1),                         // IRPGW=0: not for the PGW
		report(true, 9, ie.SecondaryRATTypeNR, 1, 1),                          // no such bearer
		&ie.IE{Type: ie.TypeSecondaryRATUsageDataReport, Value: []byte{1, 0}}, // malformed (CO): discarded
	)
	if h.TEID != 0xAAAA0001 {
		t.Fatalf("response TEID %#x, want the stored SGW TEID", h.TEID)
	}
	if c := messageCause(t, ies); c != ie.CauseRequestAccepted {
		t.Fatalf("cause %d, want 16", c)
	}
	if ie.FindFirst(ies, ie.TypeMSISDN) != nil {
		t.Fatal("MSISDN sent without an SGW relocation")
	}
	res := bearerResults(t, ies, 0)
	if len(res) != 1 || res[0].ebi != 5 || res[0].cause != ie.CauseRequestAccepted || res[0].hasCharging {
		t.Fatalf("Bearer Contexts modified %+v, want EBI 5 accepted, no Charging ID", res)
	}
	if ups := m.dp.DownlinkPeerUpdates(); len(ups) != 0 {
		t.Fatalf("S1 eNodeB F-TEID moved the downlink: %+v", ups)
	}
	u := m.s.handler.Sessions().SecondaryRATUsageOf(m.sess)
	if len(u) != 1 || u[0].RATType != ie.SecondaryRATTypeNR || u[0].DL != 10000 || u[0].UL != 3000 || u[0].Reports != 2 || !u[0].LastEnd.Equal(start.Add(time.Minute)) {
		t.Fatalf("Secondary RAT totals %+v, want NR DL 10000 UL 3000 from 2 reports", u)
	}
}

// Per-bearer outcomes and the message-level rule (§7.2.8: "If handling of
// default bearer fails, then Cause at the message level shall be a failure
// cause"; otherwise "Request accepted partially").
func TestModifyBearer_BearerOutcomes(t *testing.T) {
	m := m1Attach(t)
	mgr := m.s.handler.Sessions()
	// Audit M-15: two dedicated bearers (slots 1 and 2).
	if !mgr.PutDedicatedBearer(m.sess, session.DedicatedBearer{EBI: 6, Slot: 1, QCI: 1}) || !mgr.PutDedicatedBearer(m.sess, session.DedicatedBearer{EBI: 8, Slot: 2, QCI: 2}) {
		t.Fatal("PutDedicatedBearer")
	}
	newU := func(teid uint32) *ie.IE { return ie.NewFTEID(1, ie.IFTypeS5S8USGW, teid, newSGWIP) }

	// All three bearers move in one PFCP modification; an unknown EBI is
	// "Context not found" and makes the answer partial.
	_, ies := m.modifyBearer(t, 10,
		ie.NewBearerContext(0, ie.NewEBI(5), newU(0xD5)),
		ie.NewBearerContext(0, ie.NewEBI(6), newU(0xD6)),
		ie.NewBearerContext(0, ie.NewEBI(7), newU(0xD7)),
		ie.NewBearerContext(0, ie.NewEBI(8), newU(0xD8)),
	)
	if c := messageCause(t, ies); c != ie.CauseRequestAcceptedPartially {
		t.Fatalf("cause %d, want 17", c)
	}
	res := bearerResults(t, ies, 0)
	want := []bcResult{{ebi: 5, cause: 16}, {ebi: 6, cause: 16}, {ebi: 7, cause: ie.CauseContextNotFound}, {ebi: 8, cause: 16}}
	if len(res) != 4 || res[0] != want[0] || res[1] != want[1] || res[2] != want[2] || res[3] != want[3] {
		t.Fatalf("results %+v, want %+v", res, want)
	}
	ups := m.dp.DownlinkPeerUpdates()
	if len(ups) != 1 || ups[0].Default == nil || ups[0].Default.TEID != 0xD5 || len(ups[0].Dedicated) != 2 || ups[0].Dedicated[1].TEID != 0xD6 || ups[0].Dedicated[2].TEID != 0xD8 {
		t.Fatalf("downlink updates %+v, want one with default 0xD5 and slots 1/2 at 0xD6/0xD8", ups)
	}
	if b, _ := mgr.DedicatedBearer(m.sess, 8); b.SGWUserPlaneFTEID.TEID != 0xD8 {
		t.Fatalf("bearer 8's SGW-U F-TEID not recorded: %+v", b)
	}

	// An IPv6-only S5/8-U F-TEID cannot be served (IPv4 outer headers
	// only): on the default bearer that fails the whole message.
	v6only := &ie.IE{Type: ie.TypeFTEID, Instance: 1, Value: append([]byte{0x40 | ie.IFTypeS5S8USGW, 0, 0, 0, 0xD8}, make([]byte, 16)...)}
	_, ies = m.modifyBearer(t, 11, ie.NewBearerContext(0, ie.NewEBI(5), v6only))
	if c := messageCause(t, ies); c != ie.CauseServiceNotSupported {
		t.Fatalf("IPv6-only default bearer: cause %d, want 68", c)
	}
	// On the dedicated bearer only, the answer is partial.
	_, ies = m.modifyBearer(t, 12, ie.NewBearerContext(0, ie.NewEBI(5)), ie.NewBearerContext(0, ie.NewEBI(6), v6only))
	if c := messageCause(t, ies); c != ie.CauseRequestAcceptedPartially {
		t.Fatalf("IPv6-only dedicated bearer: cause %d, want 17", c)
	}

	// Bearer Contexts to be removed are answered as "marked for removal"
	// (instance 1) and nothing is deleted (NOTE 3).
	_, ies = m.modifyBearer(t, 13, ie.NewBearerContext(1, ie.NewEBI(6)), ie.NewBearerContext(1, ie.NewEBI(9)))
	rm := bearerResults(t, ies, 1)
	if len(rm) != 2 || rm[0] != (bcResult{ebi: 6, cause: 16}) || rm[1] != (bcResult{ebi: 9, cause: ie.CauseContextNotFound}) {
		t.Fatalf("marked for removal %+v", rm)
	}
	if _, ok := mgr.DedicatedBearer(m.sess, 6); !ok {
		t.Fatal("Bearer Context to be removed deleted the dedicated bearer")
	}
}

// A UPF failure fails the default bearer, so the relocation is refused and
// the session keeps the old SGW.
func TestModifyBearer_UPFFailureKeepsOldSGW(t *testing.T) {
	m := m1Attach(t)
	m.dp.FailDownlinkPeerUpdates(errors.New("injected PFCP failure"))
	h, ies := m.modifyBearer(t, 10,
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0xCCCC0001, newSGWIP),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewFTEID(1, ie.IFTypeS5S8USGW, 0xDDDD0001, newSGWIP)),
	)
	if c := messageCause(t, ies); c != ie.CauseSystemFailure {
		t.Fatalf("cause %d, want 72", c)
	}
	if h.TEID != 0xCCCC0001 {
		t.Fatalf("response TEID %#x, want the requesting SGW's 0xCCCC0001", h.TEID)
	}
	if res := bearerResults(t, ies, 0); len(res) != 1 || res[0].cause != ie.CauseSystemFailure {
		t.Fatalf("results %+v", res)
	}
	mgr := m.s.handler.Sessions()
	if got := mgr.SGWControl(m.sess); got.TEID != 0xAAAA0001 || mgr.SGWRelocated(m.sess) {
		t.Fatalf("SGW control %+v after a failed relocation, want the old SGW", got)
	}
	if ie.FindFirst(ies, ie.TypeMSISDN) != nil {
		t.Fatal("MSISDN on a failed relocation")
	}
}

// Table 7.2.7-1: "When Handover Indication flag is set to 1 ..., the PGW
// shall ignore this IE" — no bearer is acted on or answered.
func TestModifyBearer_HandoverIndicationIgnoresBearers(t *testing.T) {
	m := m1Attach(t)
	_, ies := m.modifyBearer(t, 10,
		&ie.IE{Type: ie.TypeIndication, Value: []byte{ie.IndicationHI, 0, 0}},
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewFTEID(1, ie.IFTypeS5S8USGW, 0xDDDD0001, newSGWIP)),
	)
	if c := messageCause(t, ies); c != ie.CauseRequestAccepted {
		t.Fatalf("cause %d", c)
	}
	if len(bearerResults(t, ies, 0)) != 0 || len(m.dp.DownlinkPeerUpdates()) != 0 {
		t.Fatal("bearer contexts acted on despite HI=1")
	}
}

// §7.7.6/§7.7.8: protocol errors reject the whole request with the
// offending IE, and change nothing.
func TestModifyBearer_ProtocolErrors(t *testing.T) {
	m := m1Attach(t)
	for i, c := range []struct {
		name          string
		ies           []*ie.IE
		cause         uint8
		offendingType uint8
		offendingInst uint8
	}{
		{"Bearer Context without EBI (§7.7.6)", []*ie.IE{ie.NewBearerContext(0, ie.NewFTEID(1, ie.IFTypeS5S8USGW, 1, newSGWIP))}, ie.CauseMandatoryIEMissing, ie.TypeBearerContext, 0},
		{"Bearer Context to be removed without EBI", []*ie.IE{ie.NewBearerContext(1)}, ie.CauseMandatoryIEMissing, ie.TypeBearerContext, 1},
		{"EBI with no value (§7.7.8)", []*ie.IE{ie.NewBearerContext(0, &ie.IE{Type: ie.TypeEBI})}, ie.CauseMandatoryIEIncorrect, ie.TypeBearerContext, 0},
		{"S5/8-U F-TEID with the wrong Interface Type", []*ie.IE{ie.NewBearerContext(0, ie.NewEBI(5), ie.NewFTEID(1, ie.IFTypeS5S8UPGW, 1, newSGWIP))}, ie.CauseMandatoryIEIncorrect, ie.TypeBearerContext, 0},
		{"S5/8-U F-TEID malformed", []*ie.IE{ie.NewBearerContext(0, ie.NewEBI(5), &ie.IE{Type: ie.TypeFTEID, Instance: 1, Value: []byte{0x84}})}, ie.CauseMandatoryIEIncorrect, ie.TypeBearerContext, 0},
		{"Bearer Context body malformed", []*ie.IE{{Type: ie.TypeBearerContext, Value: []byte{ie.TypeEBI, 0, 9, 0}}}, ie.CauseMandatoryIEIncorrect, ie.TypeBearerContext, 0},
		{"Sender F-TEID with the wrong Interface Type", []*ie.IE{ie.NewFTEID(0, ie.IFTypeS5S8CPGW, 1, newSGWIP)}, ie.CauseMandatoryIEIncorrect, ie.TypeFTEID, 0},
		{"Sender F-TEID malformed", []*ie.IE{{Type: ie.TypeFTEID, Value: []byte{0x86, 0, 0}}}, ie.CauseMandatoryIEIncorrect, ie.TypeFTEID, 0},
	} {
		raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: m.smfTEID, SequenceNumber: uint32(100 + i)}, c.ies)
		h, cause, typ, inst, ok := protocolError(t, m.s.sendRecvRaw(t, raw))
		if h.MessageType != message.MsgTypeModifyBearerResponse || cause != c.cause || !ok || typ != c.offendingType || inst != c.offendingInst {
			t.Errorf("%s: type %d cause %d offending %d/%d (present %v), want cause %d offending %d/%d", c.name, h.MessageType, cause, typ, inst, ok, c.cause, c.offendingType, c.offendingInst)
		}
		if h.TEID != 0xAAAA0001 {
			t.Errorf("%s: response TEID %#x, want the session's SGW TEID", c.name, h.TEID)
		}
	}
	if len(m.dp.DownlinkPeerUpdates()) != 0 || m.s.handler.Sessions().SGWRelocated(m.sess) {
		t.Fatal("a rejected Modify Bearer changed the session")
	}
	// An IPv6-only Sender F-TEID: GTPv2-C runs over IPv4 here.
	v6 := &ie.IE{Type: ie.TypeFTEID, Value: append([]byte{0x40 | ie.IFTypeS5S8CSGW, 0, 0, 0, 1}, make([]byte, 16)...)}
	if _, ies := m.modifyBearer(t, 200, v6); messageCause(t, ies) != ie.CauseServiceNotSupported {
		t.Fatalf("IPv6-only Sender F-TEID: cause %d, want 68", messageCause(t, ies))
	}
}

// A handed-over leg (audit M-2) has no bearers left on this access. The
// old SGW is silent, so the old leg stays handed over until its Delete
// Bearer Request times out.
func TestModifyBearer_HandedOverLeg(t *testing.T) {
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dp, true, false)
	newFakeOldPeer(t, true)
	const imsi = "001010000000077"
	_, ies := acceptedCause(t, s.sendRecvRaw(t, csReq(1, imsi, "internet", oldPeerIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 5, ie.RATTypeEUTRAN, nil)))
	smfTEID := smfControlTEID(t, ies)
	sess, _ := s.handler.Sessions().GetByTEID(smfTEID)
	accept(t, s, csReq(2, imsi, "internet", netip.MustParseAddr("10.2.2.2"), ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xC1, 0xC2, 5, ie.RATTypeWLAN, hiIndication))
	if !s.handler.Sessions().HandedOver(sess) {
		t.Fatal("old leg not handed over")
	}
	raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeModifyBearerRequest, TEID: smfTEID, SequenceNumber: 3},
		[]*ie.IE{ie.NewBearerContext(0, ie.NewEBI(5), ie.NewFTEID(1, ie.IFTypeS5S8USGW, 0xD1, newSGWIP))})
	_, resp, err := message.Parse(s.sendRecvRaw(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	if c := messageCause(t, resp); c != ie.CauseContextNotFound {
		t.Fatalf("handed-over leg: cause %d, want 64", c)
	}
	if res := bearerResults(t, resp, 0); len(res) != 1 || res[0].cause != ie.CauseContextNotFound {
		t.Fatalf("results %+v", res)
	}
	if len(dp.DownlinkPeerUpdates()) != 0 {
		t.Fatal("a handed-over leg moved the PDN connection's downlink")
	}
}

// H-8 discipline: Modify Bearer relocations race readers of the SGW
// control F-TEID (run under -race).
func TestModifyBearer_RelocationRace(t *testing.T) {
	m := m1Attach(t)
	mgr := m.s.handler.Sessions()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = mgr.SGWControl(m.sess)
				_ = mgr.All()
			}
		}
	}()
	for i := 0; i < 20; i++ {
		ip := netip.AddrFrom4([4]byte{10, 3, 3, byte(i + 1)})
		m.modifyBearer(t, uint32(300+i), ie.NewFTEID(0, ie.IFTypeS5S8CSGW, uint32(0xF000+i), ip))
	}
	close(stop)
	wg.Wait()
	if got := mgr.SGWControl(m.sess); got.TEID != 0xF000+19 {
		t.Fatalf("final SGW TEID %#x", got.TEID)
	}
}
