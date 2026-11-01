package gtpc_test

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	"vectorcore-upf/internal/smf/gx"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/session"
)

// Audit M-15 (bearer binding, TS 23.203 §6.1.1.4) and M-3 (APN-AMBR
// modification), driven through HandleReAuth (the Gx RAR entry point)
// against a fake SGW on the real GTPv2-C transport and the stub UPF.

// bearerSGWIP is the fake SGW's S5/S8-C address in these tests.
var bearerSGWIP = netip.MustParseAddr("127.0.0.5")

// sgwRequest is one distinct bearer request the fake SGW received.
type sgwRequest struct {
	typ  uint8
	ies  []*ie.IE
	bcs  []bcSeen
	ebis []uint8 // Delete Bearer Request "EPS Bearer IDs" (instance 1)
	lbi  uint8   // Create Bearer Request LBI
	ambr *[2]uint32
}

// bcSeen is a Bearer Context of a request, decoded.
type bcSeen struct {
	ebi        uint8
	tft        tft.TFT
	hasTFT     bool
	qos        ie.BearerQoS
	hasQoS     bool
	chargingID uint32
	s58uFTEID  *ie.FTEID
}

// fakeBearerSGW answers Create Bearer (accepted, EBIs from 6 up), Update
// Bearer and Delete Bearer Requests (accepted) once each type's gate is
// open, and records each distinct request (by sequence number — the
// SMF's T3 retransmits repeat it). reject* make it refuse.
type fakeBearerSGW struct {
	conn *net.UDPConn

	rejectCreates, rejectUpdates atomic.Bool

	mu      sync.Mutex
	seen    map[uint32]bool
	reqs    []sgwRequest
	nextEBI uint8
	gates   map[uint8]chan struct{}
}

func newFakeBearerSGW(t *testing.T) *fakeBearerSGW {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bearerSGWIP.AsSlice(), Port: 2123})
	if err != nil {
		t.Skipf("cannot bind %s:2123: %v", bearerSGWIP, err)
	}
	f := &fakeBearerSGW{conn: c, seen: map[uint32]bool{}, nextEBI: 6, gates: map[uint8]chan struct{}{}}
	for _, typ := range []uint8{message.MsgTypeCreateBearerRequest, message.MsgTypeUpdateBearerRequest, message.MsgTypeDeleteBearerRequest} {
		g := make(chan struct{})
		close(g)
		f.gates[typ] = g
	}
	t.Cleanup(func() { _ = c.Close() })
	go f.serve()
	return f
}

// hold makes requests of typ wait until the returned release is called.
func (f *fakeBearerSGW) hold(typ uint8) (release func()) {
	g := make(chan struct{})
	f.mu.Lock()
	f.gates[typ] = g
	f.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(g) }) }
}

func decodeBC(b *ie.IE) bcSeen {
	var out bcSeen
	ch, err := b.ChildIEs()
	if err != nil {
		return out
	}
	out.ebi, _ = ie.FindFirst(ch, ie.TypeEBI).EBIValue()
	if t := ie.FindFirst(ch, ie.TypeBearerTFT); t != nil {
		out.tft, _ = tft.Decode(t.Value)
		out.hasTFT = true
	}
	if q := ie.FindFirst(ch, ie.TypeBearerQoS); q != nil {
		out.qos, _ = q.BearerQoSValue()
		out.hasQoS = true
	}
	if c := ie.FindFirst(ch, ie.TypeChargingID); c != nil {
		out.chargingID, _ = c.ChargingIDValue()
	}
	if p := ie.FindInstance(ch, ie.TypeFTEID, 1); p != nil {
		if v, err := p.FTEIDValue(); err == nil {
			out.s58uFTEID = &v
		}
	}
	return out
}

func (f *fakeBearerSGW) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		hdr, ies, err := message.Parse(append([]byte(nil), buf[:n]...))
		if err != nil {
			continue
		}
		f.mu.Lock()
		gate := f.gates[hdr.MessageType]
		first := !f.seen[hdr.SequenceNumber]
		f.seen[hdr.SequenceNumber] = true
		var resp []byte
		accepted := ie.NewCause(ie.CauseRequestAccepted, 0, 0, 0, nil)
		req := sgwRequest{typ: hdr.MessageType, ies: ies}
		for _, b := range ie.FindAll(ies, ie.TypeBearerContext) {
			req.bcs = append(req.bcs, decodeBC(b))
		}
		switch hdr.MessageType {
		case message.MsgTypeCreateBearerRequest:
			req.lbi, _ = ie.FindInstance(ies, ie.TypeEBI, 0).EBIValue()
			cause := accepted
			if f.rejectCreates.Load() {
				cause = ie.NewCause(ie.CauseRequestRejected, 0, 0, 0, nil)
			}
			ebi := f.nextEBI
			if first && !f.rejectCreates.Load() {
				f.nextEBI++
			}
			resp, _ = message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateBearerResponse, TEID: 0x77, SequenceNumber: hdr.SequenceNumber},
				[]*ie.IE{cause, ie.NewBearerContext(0, ie.NewEBI(ebi), cause, ie.NewFTEID(2, ie.IFTypeS5S8USGW, 0x9000+uint32(ebi), bearerSGWIP))})
		case message.MsgTypeUpdateBearerRequest:
			if a := ie.FindFirst(ies, ie.TypeAMBR); a != nil {
				ul, dl, _ := a.AMBRValue()
				req.ambr = &[2]uint32{ul, dl}
			}
			cause := accepted
			if f.rejectUpdates.Load() {
				cause = ie.NewCause(ie.CauseRequestRejected, 0, 0, 0, nil)
			}
			var out []*ie.IE
			out = append(out, cause)
			for _, bc := range req.bcs {
				out = append(out, ie.NewBearerContext(0, ie.NewEBI(bc.ebi), cause))
			}
			resp, _ = message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeUpdateBearerResponse, TEID: 0x77, SequenceNumber: hdr.SequenceNumber}, out)
		case message.MsgTypeDeleteBearerRequest:
			out := []*ie.IE{accepted}
			for _, e := range ie.FindAll(ies, ie.TypeEBI) {
				if e.Instance == 1 {
					v, _ := e.EBIValue()
					req.ebis = append(req.ebis, v)
					out = append(out, ie.NewBearerContext(0, ie.NewEBI(v), accepted))
				}
			}
			resp, _ = message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteBearerResponse, TEID: 0x77, SequenceNumber: hdr.SequenceNumber}, out)
		}
		if first {
			f.reqs = append(f.reqs, req)
		}
		f.mu.Unlock()
		if resp == nil {
			continue
		}
		go func(resp []byte, from *net.UDPAddr) {
			<-gate
			_, _ = f.conn.WriteToUDP(resp, from)
		}(resp, from)
	}
}

// requests returns the distinct requests of typ received so far.
func (f *fakeBearerSGW) requests(typ uint8) []sgwRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sgwRequest
	for _, r := range f.reqs {
		if r.typ == typ {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeBearerSGW) count(typ uint8) int { return len(f.requests(typ)) }

// bindingFixture: an S5/S8 session with a Gx session, its SGW at the fake
// SGW, default bearer QCI 9 / PL 8 (TS 23.203 Table 6.1.7-A non-GBR),
// stored directly.
type bindingFixture struct {
	s    *testServer
	sgw  *fakeBearerSGW
	stub *dataplane.StubProvisioner
	sess *session.Session
}

func newBindingFixture(t *testing.T) *bindingFixture {
	t.Helper()
	sgw := newFakeBearerSGW(t)
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims", Policy: policy.Rule{DSCPByQCI: map[uint8]uint8{1: 46}}}}, stub, false, false)
	sess := &session.Session{
		IMSI: "001010000001515", AccessType: session.AccessTypeS5S8, APN: "ims",
		UEIP: netip.MustParseAddr("10.45.0.2"), UEIPv6: netip.MustParseAddr("2001:db8:45::2"), DefaultEBI: 5,
		BearerQoS:       session.BearerQoS{QCI: 9, PL: 8, PCI: 1, PVI: 1},
		SGWControlFTEID: session.FTEID{TEID: 0x77, IPv4: bearerSGWIP},
		SMFControlTEID:  0x1515,
		UPFProvisioned:  dataplane.Provisioned{SEID: 0x15, CPSEID: 0x15},
		GxSessionID:     "gx;m15",
	}
	sess.SetInitialAPNAMBR(&policy.AMBR{UL: 1000, DL: 2000})
	if err := s.handler.Sessions().Put(sess); err != nil {
		t.Fatal(err)
	}
	return &bindingFixture{s: s, sgw: sgw, stub: stub, sess: sess}
}

func (f *bindingFixture) rar(t *testing.T, r gx.ReAuth) {
	t.Helper()
	if rc := f.s.handler.HandleReAuth("gx;m15", r); rc != 2001 {
		t.Fatalf("RAA %d", rc)
	}
}

func (f *bindingFixture) bearers() []session.DedicatedBearer {
	return f.s.handler.Sessions().DedicatedBearers(f.sess)
}

// settle waits until no binding run is in progress any more.
func (f *bindingFixture) settle(t *testing.T) {
	t.Helper()
	waitFor(t, "the binding run to finish", func() bool {
		if !f.s.handler.Sessions().StartBinding(f.sess) {
			return false
		}
		f.s.handler.Sessions().BindingDone(f.sess)
		return true
	})
}

// gbrRule is a GBR rule (QCI 1, ARP PL 2) with one downlink+uplink flow
// to remote UDP port.
func gbrRule(name string, prec uint32, port uint16, gbr uint64) policy.DynamicRule {
	return policy.DynamicRule{Name: name, HasQoS: true, QCI: 1, PL: 2, PCI: 1, PVI: 0,
		HasGBR: true, GBRULKbps: gbr, GBRDLKbps: gbr, HasMBR: true, MBRULKbps: 2 * gbr, MBRDLKbps: 2 * gbr,
		HasPrecedence: true, Precedence: prec,
		Flows: []policy.Flow{{Direction: tft.DirectionBidirection, HasProtocol: true, Protocol: 17, RemotePortLo: port, RemotePortHi: port}}}
}

// TestBinding_SameKeyShareOneBearer: two GBR rules with the same QCI and
// ARP are bound to one bearer (TS 23.203 §6.1.1.4) whose GBR/MBR are the
// sums (TS 29.212 §4.5.5.3), with a TFT of both rules' filters in
// Precedence order, the bearer's own Charging ID (TS 29.274 Table 7.2.3-2,
// TS 32.251 §5.1.3), and UPF rules on its own GBR QER with the QCI's DSCP.
func TestBinding_SameKeyShareOneBearer(t *testing.T) {
	f := newBindingFixture(t)
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("video", 20, 5004, 100), gbrRule("voice", 10, 5060, 50)}})
	waitFor(t, "the dedicated bearer", func() bool { return len(f.bearers()) == 1 })
	f.settle(t)
	cbs := f.sgw.requests(message.MsgTypeCreateBearerRequest)
	if len(cbs) != 1 {
		t.Fatalf("%d Create Bearer Requests, want 1", len(cbs))
	}
	cb := cbs[0]
	if cb.lbi != 5 || len(cb.bcs) != 1 {
		t.Fatalf("LBI %d, %d Bearer Contexts", cb.lbi, len(cb.bcs))
	}
	bc := cb.bcs[0]
	if bc.ebi != 0 || !bc.hasTFT || bc.tft.Op != tft.OpCreateNewTFT || len(bc.tft.Filters) != 2 {
		t.Fatalf("Bearer Context %+v", bc)
	}
	if bc.tft.Filters[0].RemotePortLo != 5060 || bc.tft.Filters[1].RemotePortLo != 5004 ||
		bc.tft.Filters[0].Precedence >= bc.tft.Filters[1].Precedence || bc.tft.Filters[0].Direction != tft.DirectionBidirection {
		t.Fatalf("TFT filters %+v, want voice (Precedence 10) before video (20)", bc.tft.Filters)
	}
	if q := bc.qos; q.QCI != 1 || q.PL != 2 || q.GBRUL != 150 || q.GBRDL != 150 || q.MBRUL != 300 {
		t.Fatalf("Bearer QoS %+v, want QCI 1 PL 2 GBR 150 MBR 300 (sums)", q)
	}
	if bc.chargingID == 0 || bc.s58uFTEID == nil || bc.s58uFTEID.IntfType != ie.IFTypeS5S8UPGW {
		t.Fatalf("Charging Id %d, S5/8-U PGW F-TEID %+v", bc.chargingID, bc.s58uFTEID)
	}
	b := f.bearers()[0]
	if b.EBI != 6 || b.ChargingID != bc.chargingID || len(b.Rules) != 2 || b.SGWUserPlaneFTEID.TEID != 0x9006 {
		t.Fatalf("bearer %+v", b)
	}
	ub := f.stub.Bearers()[b.Slot]
	if !ub.Rules.GBR || ub.Rules.QoS.GBRDL != 150 || len(ub.Filters) != 2 || ub.Peer.TEID != 0x9006 || !ub.Marking.Set || ub.Marking.DSCP != 46 {
		t.Fatalf("UPF bearer %+v", ub)
	}
	if ub.Rules.UEIPv6 != f.sess.UEIPv6 || ub.Rules.UEIP != f.sess.UEIP {
		t.Fatal("UPF bearer without both UE addresses (the old dedicated downlink PDR was IPv4-only)")
	}
}

// TestBinding_KeysAndDefaultBearer: different keys get different bearers;
// a non-GBR rule with the default bearer's QCI and ARP binds to the
// default bearer (no signalling); a non-GBR rule with another QCI gets a
// non-GBR bearer with zero bitrates (TS 29.274 §8.15) on the APN-AMBR QER.
func TestBinding_KeysAndDefaultBearer(t *testing.T) {
	f := newBindingFixture(t)
	onDefault := policy.DynamicRule{Name: "web", HasQoS: true, QCI: 9, PL: 8, PCI: 1, PVI: 1,
		Flows: []policy.Flow{{Direction: tft.DirectionBidirection, HasProtocol: true, Protocol: 6, RemotePortLo: 80, RemotePortHi: 80}}}
	nonGBR := policy.DynamicRule{Name: "signal", HasQoS: true, QCI: 5, PL: 1, PCI: 1, PVI: 1, HasMBR: true, MBRULKbps: 500, MBRDLKbps: 500,
		Flows: []policy.Flow{{Direction: tft.DirectionBidirection, HasProtocol: true, Protocol: 17, RemotePortLo: 5060, RemotePortHi: 5060}}}
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{onDefault, nonGBR, gbrRule("voice", 10, 5004, 50)}})
	waitFor(t, "two dedicated bearers", func() bool { return len(f.bearers()) == 2 })
	f.settle(t)
	if n := f.sgw.count(message.MsgTypeCreateBearerRequest); n != 2 {
		t.Fatalf("%d Create Bearer Requests, want 2 (the QCI 9 rule stays on the default bearer)", n)
	}
	slots := map[uint8]bool{}
	for _, b := range f.bearers() {
		slots[b.Slot] = true
		if b.QCI == 5 && (b.MBRUL != 0 || b.GBRUL != 0) {
			t.Fatalf("non-GBR bearer bitrates %+v, want zero", b)
		}
	}
	if len(slots) != 2 {
		t.Fatalf("slots %v, want two distinct", slots)
	}
	for _, cb := range f.sgw.requests(message.MsgTypeCreateBearerRequest) {
		if q := cb.bcs[0].qos; q.QCI == 5 && (q.MBRUL != 0 || q.GBRUL != 0) {
			t.Fatalf("non-GBR Bearer QoS %+v, want zero bitrates", q)
		}
	}
	for _, ub := range f.stub.Bearers() {
		if !ub.Rules.GBR && (ub.Rules.QoS.HasMBR || ub.Rules.QoS.HasGBR) {
			t.Fatalf("non-GBR UPF bearer has its own MBR: %+v", ub.Rules)
		}
	}
}

// TestBinding_AddRemoveModify: a rule added to a key with a bearer is an
// Update Bearer Request with "Add packet filters to existing TFT" and the
// new sums; removing it is "Delete packet filters from existing TFT"; a
// re-installed (modified) rule's filters are exchanged; removing the last
// rule deletes the bearer (EPS Bearer IDs, instance 1) and frees its
// Charging ID.
func TestBinding_AddRemoveModify(t *testing.T) {
	f := newBindingFixture(t)
	baseIDs := f.s.handler.ChargingIDsInUse()
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}})
	waitFor(t, "the bearer", func() bool { return len(f.bearers()) == 1 })
	f.settle(t)
	if f.s.handler.ChargingIDsInUse() != baseIDs+1 {
		t.Fatalf("Charging IDs %d, want %d", f.s.handler.ChargingIDsInUse(), baseIDs+1)
	}

	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("video", 20, 5004, 100)}})
	waitFor(t, "an Update Bearer Request", func() bool { return f.sgw.count(message.MsgTypeUpdateBearerRequest) == 1 })
	f.settle(t)
	ub := f.sgw.requests(message.MsgTypeUpdateBearerRequest)[0]
	if ub.ambr == nil || ub.ambr[0] != 1000 || ub.ambr[1] != 2000 {
		t.Fatalf("Update Bearer APN-AMBR %v, want the session's 1000/2000 (Table 7.2.15-1: M)", ub.ambr)
	}
	bc := ub.bcs[0]
	if bc.ebi != 6 || bc.tft.Op != tft.OpAddFilters || len(bc.tft.Filters) != 1 || bc.tft.Filters[0].ID != 2 || bc.qos.GBRDL != 150 {
		t.Fatalf("add: %+v", bc)
	}
	if n := len(f.stub.Bearers()[1].Filters); n != 2 {
		t.Fatalf("UPF filters %d, want 2", n)
	}

	// Modify voice (new port): its filter is exchanged (add, then delete).
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5062, 50)}})
	waitFor(t, "two more Update Bearer Requests", func() bool { return f.sgw.count(message.MsgTypeUpdateBearerRequest) == 3 })
	f.settle(t)
	ubs := f.sgw.requests(message.MsgTypeUpdateBearerRequest)
	if ubs[1].bcs[0].tft.Op != tft.OpAddFilters || ubs[2].bcs[0].tft.Op != tft.OpDeleteFilters || len(ubs[2].bcs[0].tft.IDs) != 1 || ubs[2].bcs[0].tft.IDs[0] != 1 {
		t.Fatalf("modify: %+v then %+v", ubs[1].bcs[0].tft, ubs[2].bcs[0].tft)
	}
	if q := ubs[2].bcs[0].qos; q.GBRDL != 150 {
		t.Fatalf("after modify GBR %d, want 150", q.GBRDL)
	}
	ports := map[uint16]bool{}
	for _, fl := range f.stub.Bearers()[1].Filters {
		ports[fl.SDF.RemotePort] = true
	}
	if !ports[5062] || !ports[5004] || ports[5060] || len(ports) != 2 {
		t.Fatalf("UPF filter ports %v, want 5062 and 5004", ports)
	}

	f.rar(t, gx.ReAuth{RemoveNames: []string{"video"}})
	waitFor(t, "the delete-filters Update", func() bool { return f.sgw.count(message.MsgTypeUpdateBearerRequest) == 4 })
	f.settle(t)
	if q := f.sgw.requests(message.MsgTypeUpdateBearerRequest)[3].bcs[0]; q.tft.Op != tft.OpDeleteFilters || q.qos.GBRDL != 50 {
		t.Fatalf("remove video: %+v", q)
	}

	f.rar(t, gx.ReAuth{RemoveNames: []string{"voice"}})
	waitFor(t, "no bearer", func() bool { return len(f.bearers()) == 0 })
	dbs := f.sgw.requests(message.MsgTypeDeleteBearerRequest)
	if len(dbs) != 1 || len(dbs[0].ebis) != 1 || dbs[0].ebis[0] != 6 {
		t.Fatalf("Delete Bearer Requests %+v", dbs)
	}
	if len(f.stub.Bearers()) != 0 || f.s.handler.ChargingIDsInUse() != baseIDs {
		t.Fatalf("UPF bearers %d, Charging IDs %d (want 0, %d)", len(f.stub.Bearers()), f.s.handler.ChargingIDsInUse(), baseIDs)
	}
}

// TestBinding_RejectedCreateNotRetried: a refused Create Bearer marks the
// rules failed — no retry loop — until the PCRF changes them.
func TestBinding_RejectedCreateNotRetried(t *testing.T) {
	f := newBindingFixture(t)
	f.sgw.rejectCreates.Store(true)
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}})
	waitFor(t, "a Create Bearer Request", func() bool { return f.sgw.count(message.MsgTypeCreateBearerRequest) == 1 })
	f.settle(t)
	time.Sleep(200 * time.Millisecond)
	if n := f.sgw.count(message.MsgTypeCreateBearerRequest); n != 1 || len(f.bearers()) != 0 || len(f.stub.Bearers()) != 0 {
		t.Fatalf("%d Create Bearer Requests, %d bearers, %d UPF bearers; want 1, 0, 0", n, len(f.bearers()), len(f.stub.Bearers()))
	}
	// An unrelated change (a binding run) does not retry it either.
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{{Name: "charging-only"}}})
	f.settle(t)
	time.Sleep(200 * time.Millisecond)
	if n := f.sgw.count(message.MsgTypeCreateBearerRequest); n != 1 {
		t.Fatalf("%d Create Bearer Requests after unrelated RARs", n)
	}
	f.sgw.rejectCreates.Store(false)
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}})
	waitFor(t, "the bearer after re-install", func() bool { return len(f.bearers()) == 1 })
}

// TestBinding_RejectedAddRolledBack: a refused Update Bearer takes the new
// filters off the UPF again, keeps the bearer as it was, and marks the
// rule failed.
func TestBinding_RejectedAddRolledBack(t *testing.T) {
	f := newBindingFixture(t)
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}})
	waitFor(t, "the bearer", func() bool { return len(f.bearers()) == 1 })
	f.settle(t)
	f.sgw.rejectUpdates.Store(true)
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{gbrRule("video", 20, 5004, 100)}})
	waitFor(t, "an Update Bearer Request", func() bool { return f.sgw.count(message.MsgTypeUpdateBearerRequest) == 1 })
	f.settle(t)
	if b := f.bearers()[0]; len(b.Rules) != 1 || b.GBRDL != 50 {
		t.Fatalf("bearer after refused add: %+v", b)
	}
	if ub := f.stub.Bearers()[1]; len(ub.Filters) != 1 || ub.Rules.QoS.GBRDL != 50 {
		t.Fatalf("UPF bearer after refused add: %+v", ub)
	}
	if _, failed := f.s.handler.Sessions().PCCRules(f.sess); !failed["video"] {
		t.Fatal("refused rule not marked failed")
	}
}

// TestBinding_ConcurrentRARs (audit M-16 under M-15): RARs arriving while
// a procedure is unanswered start no second procedure for the same
// change, and a remove during creation deletes the bearer once it exists.
func TestBinding_ConcurrentRARs(t *testing.T) {
	f := newBindingFixture(t)
	release := f.sgw.hold(message.MsgTypeCreateBearerRequest)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.s.handler.HandleReAuth("gx;m15", gx.ReAuth{Install: []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}})
		}()
	}
	wg.Wait()
	waitFor(t, "a Create Bearer Request", func() bool { return f.sgw.count(message.MsgTypeCreateBearerRequest) >= 1 })
	f.rar(t, gx.ReAuth{RemoveNames: []string{"voice"}})
	time.Sleep(200 * time.Millisecond) // any second procedure would have started
	release()
	waitFor(t, "a Delete Bearer Request", func() bool { return f.sgw.count(message.MsgTypeDeleteBearerRequest) == 1 })
	f.settle(t)
	if n := f.sgw.count(message.MsgTypeCreateBearerRequest); n != 1 {
		t.Fatalf("%d Create Bearer Requests, want 1", n)
	}
	if len(f.bearers()) != 0 || len(f.stub.Bearers()) != 0 {
		t.Fatal("the bearer of a rule removed during its creation is still there")
	}
}

// TestAPNAMBR_RARModification (audit M-3): a RAR's command-level APN-AMBR
// is an Update Bearer Request with the default bearer's EBI alone (TS
// 23.401 §5.4.2.1 "For APN-AMBR, the EPS bearer identity must refer to a
// non-GBR bearer"), then the UPF's APN-AMBR QER; refused, the old value
// stays and the UPF is not touched.
func TestAPNAMBR_RARModification(t *testing.T) {
	f := newBindingFixture(t)
	f.rar(t, gx.ReAuth{APNAMBR: &policy.AMBR{UL: 3000, DL: 9000}})
	waitFor(t, "the UPF APN-AMBR update", func() bool { return len(f.stub.APNAMBRUpdates()) == 1 })
	ubs := f.sgw.requests(message.MsgTypeUpdateBearerRequest)
	if len(ubs) != 1 || ubs[0].ambr == nil || ubs[0].ambr[0] != 3000 || ubs[0].ambr[1] != 9000 {
		t.Fatalf("Update Bearer Requests %+v", ubs)
	}
	if bcs := ubs[0].bcs; len(bcs) != 1 || bcs[0].ebi != 5 || bcs[0].hasTFT || bcs[0].hasQoS {
		t.Fatalf("Bearer Contexts %+v, want only the default bearer's EBI", bcs)
	}
	if q := f.stub.APNAMBRUpdates()[0]; !q.HasMBR || q.MBRUL != 3000 || q.MBRDL != 9000 {
		t.Fatalf("UPF update %+v", q)
	}
	// The same value again: nothing to do.
	f.rar(t, gx.ReAuth{APNAMBR: &policy.AMBR{UL: 3000, DL: 9000}})
	f.settle(t)
	f.sgw.rejectUpdates.Store(true)
	f.rar(t, gx.ReAuth{APNAMBR: &policy.AMBR{UL: 1, DL: 1}})
	waitFor(t, "the refused Update Bearer", func() bool { return f.sgw.count(message.MsgTypeUpdateBearerRequest) == 2 })
	f.settle(t)
	if n := len(f.stub.APNAMBRUpdates()); n != 1 {
		t.Fatalf("%d UPF updates, want 1 (a refused change is not applied)", n)
	}
	if cur, want := f.s.handler.Sessions().APNAMBR(f.sess); cur.UL != 3000 || want != nil {
		t.Fatalf("current %+v want %+v", cur, want)
	}
}

// TestBinding_FilterLimit: a rule that would take a bearer past 15 packet
// filters (TS 24.008 Table 10.5.162) is not bound; the others are.
func TestBinding_FilterLimit(t *testing.T) {
	f := newBindingFixture(t)
	big := gbrRule("big", 10, 1000, 10)
	for p := uint16(1001); p < 1014; p++ {
		big.Flows = append(big.Flows, policy.Flow{Direction: tft.DirectionDownlink, HasProtocol: true, Protocol: 17, RemotePortLo: p, RemotePortHi: p})
	}
	// 14 flows; "small" needs 2 more -> 16.
	small := gbrRule("small", 20, 2000, 10)
	small.Flows = append(small.Flows, small.Flows[0])
	small.Flows[1].RemotePortLo, small.Flows[1].RemotePortHi = 2001, 2001
	f.rar(t, gx.ReAuth{Install: []policy.DynamicRule{big, small}})
	waitFor(t, "the bearer", func() bool { return len(f.bearers()) == 1 })
	f.settle(t)
	if b := f.bearers()[0]; len(b.Rules) != 1 || b.Rules[0].Rule.Name != "big" {
		t.Fatalf("bearer rules %+v", b.Rules)
	}
	if _, failed := f.s.handler.Sessions().PCCRules(f.sess); !failed["small"] {
		t.Fatal("over-limit rule not marked failed")
	}
}

// TestBinding_AfterHandoverTo3GPP (audit M-15 with M-2): the PCC rules
// move with the PDN connection (session.Manager.TransferPDN); on the
// non-3GPP access no dedicated bearer exists, and once it moves to S5/S8
// the binding run sets the dedicated bearer up there (TS 23.402 §8.2.1.1
// step 8: PCC rules applied once the new access exists).
func TestBinding_AfterHandoverTo3GPP(t *testing.T) {
	sgw := newFakeBearerSGW(t)
	dp := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dp, true, false)
	newFakeOldPeer(t, false)
	const imsi = "001010000001516"
	accept(t, s, csReq(1, imsi, "ims", oldPeerIP, ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, nil))
	wifi, ok := s.handler.Sessions().Get(imsi, session.AccessTypeS2B, 5)
	if !ok {
		t.Fatal("S2b session missing")
	}
	s.handler.Sessions().UpdatePCCRules(wifi, []policy.DynamicRule{gbrRule("voice", 10, 5060, 50)}, nil)

	accept(t, s, csReq(2, imsi, "ims", bearerSGWIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x77, 0x6601, 6, ie.RATTypeEUTRAN, hiIndication))
	lte, ok := s.handler.Sessions().Get(imsi, session.AccessTypeS5S8, 6)
	if !ok {
		t.Fatal("S5/S8 session missing")
	}
	waitFor(t, "the dedicated bearer on S5/S8", func() bool { return len(s.handler.Sessions().DedicatedBearers(lte)) == 1 })
	if cb := sgw.requests(message.MsgTypeCreateBearerRequest); len(cb) != 1 || cb[0].lbi != 6 {
		t.Fatalf("Create Bearer Requests %+v, want one with LBI 6", cb)
	}
}
