package gtpc

import (
	"net/netip"
	"reflect"
	"testing"

	"vectorcore-upf/internal/gtpv2/tft"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/session"
)

// Audit M-15: the bearer binding planner on its own (no I/O).

var defKey = policy.BindingKey{QCI: 9, PL: 8, PCI: 1, PVI: 1}

func flow(port uint16) policy.Flow {
	return policy.Flow{Direction: tft.DirectionBidirection, HasProtocol: true, Protocol: 17, RemotePortLo: port, RemotePortHi: port}
}

func rule(name string, qci, pl uint8, flows ...policy.Flow) policy.DynamicRule {
	return policy.DynamicRule{Name: name, HasQoS: true, QCI: qci, PL: pl, PCI: 1, PVI: 1, Flows: flows}
}

func bound(ebi uint8, r policy.DynamicRule, ids ...uint8) session.DedicatedBearer {
	return session.DedicatedBearer{EBI: ebi, Slot: ebi - 5, QCI: r.QCI, PL: r.PL, PCI: r.PCI, PVI: r.PVI,
		Rules: []session.BoundRule{{Rule: r, FilterIDs: ids, Precedences: ids}}}
}

func kinds(p bindingPlan) []stepKind {
	var k []stepKind
	for _, s := range p.steps {
		k = append(k, s.kind)
	}
	return k
}

func TestPlanBinding(t *testing.T) {
	voice := rule("voice", 1, 2, flow(5060))
	video := rule("video", 1, 2, flow(5004))
	signal := rule("signal", 5, 1, flow(5061))
	web := rule("web", 9, 8, flow(80)) // the default bearer's key
	noQoS := policy.DynamicRule{Name: "charging-only", Flows: []policy.Flow{flow(1)}}
	noFlow := rule("noflow", 1, 2)

	t.Run("create per key, default-bearer rules ignored", func(t *testing.T) {
		p := planBinding(defKey, []policy.DynamicRule{web, noQoS, video, voice, signal}, nil, nil)
		if !reflect.DeepEqual(kinds(p), []stepKind{stepCreate, stepCreate}) || len(p.fail) != 0 {
			t.Fatalf("steps %v fail %v", kinds(p), p.fail)
		}
		byQCI := map[uint8][]string{}
		for _, st := range p.steps {
			byQCI[st.key.QCI] = ruleNames(st.add)
		}
		if !reflect.DeepEqual(byQCI[1], []string{"video", "voice"}) || !reflect.DeepEqual(byQCI[5], []string{"signal"}) {
			t.Fatalf("bearers %v", byQCI)
		}
	})
	t.Run("rule without flows fails", func(t *testing.T) {
		p := planBinding(defKey, []policy.DynamicRule{noFlow}, nil, nil)
		if len(p.steps) != 0 || !reflect.DeepEqual(p.fail, []string{"noflow"}) {
			t.Fatalf("steps %v fail %v", kinds(p), p.fail)
		}
	})
	t.Run("failed rules are skipped", func(t *testing.T) {
		p := planBinding(defKey, []policy.DynamicRule{voice}, map[string]bool{"voice": true}, nil)
		if len(p.steps) != 0 {
			t.Fatalf("steps %v", kinds(p))
		}
	})
	t.Run("up to date: nothing", func(t *testing.T) {
		p := planBinding(defKey, []policy.DynamicRule{voice}, nil, []session.DedicatedBearer{bound(6, voice, 1)})
		if len(p.steps) != 0 {
			t.Fatalf("steps %v", kinds(p))
		}
	})
	t.Run("add to existing bearer", func(t *testing.T) {
		p := planBinding(defKey, []policy.DynamicRule{voice, video}, nil, []session.DedicatedBearer{bound(6, voice, 1)})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepAdd}) || p.steps[0].add[0].Name != "video" {
			t.Fatalf("steps %v", kinds(p))
		}
	})
	t.Run("remove one of two", func(t *testing.T) {
		b := bound(6, voice, 1)
		b.Rules = append(b.Rules, session.BoundRule{Rule: video, FilterIDs: []uint8{2}, Precedences: []uint8{2}})
		p := planBinding(defKey, []policy.DynamicRule{voice}, nil, []session.DedicatedBearer{b})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepRemove}) || p.steps[0].remove[0].Rule.Name != "video" {
			t.Fatalf("steps %v", kinds(p))
		}
	})
	t.Run("last rule gone: delete, batched", func(t *testing.T) {
		p := planBinding(defKey, nil, nil, []session.DedicatedBearer{bound(7, signal, 1), bound(6, voice, 1)})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepDelete}) || len(p.steps[0].bearers) != 2 || p.steps[0].bearers[0].EBI != 6 {
			t.Fatalf("steps %+v", p.steps)
		}
	})
	t.Run("modified rule: add new version first", func(t *testing.T) {
		v2 := rule("voice", 1, 2, flow(5062))
		p := planBinding(defKey, []policy.DynamicRule{v2}, nil, []session.DedicatedBearer{bound(6, voice, 1)})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepAdd}) {
			t.Fatalf("steps %v", kinds(p))
		}
		// After the add, the stale version is removed.
		b := bound(6, voice, 1)
		b.Rules = append(b.Rules, session.BoundRule{Rule: v2, FilterIDs: []uint8{2}, Precedences: []uint8{2}})
		p = planBinding(defKey, []policy.DynamicRule{v2}, nil, []session.DedicatedBearer{b})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepRemove}) || p.steps[0].remove[0].FilterIDs[0] != 1 {
			t.Fatalf("second pass %+v", p.steps)
		}
	})
	t.Run("rule changes key: moves bearers", func(t *testing.T) {
		moved := rule("voice", 2, 2, flow(5060))
		p := planBinding(defKey, []policy.DynamicRule{moved}, nil, []session.DedicatedBearer{bound(6, voice, 1)})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepDelete, stepCreate}) {
			t.Fatalf("steps %v", kinds(p))
		}
	})
	t.Run("no room beside stale filters: recreate", func(t *testing.T) {
		var flows []policy.Flow
		for i := uint16(0); i < 10; i++ {
			flows = append(flows, flow(1000+i))
		}
		old := rule("bulk", 1, 2, flows...)
		ids := []uint8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
		renewed := rule("bulk", 1, 2, append(flows[1:], flow(2000))...)
		p := planBinding(defKey, []policy.DynamicRule{renewed}, nil, []session.DedicatedBearer{bound(6, old, ids...)})
		if !reflect.DeepEqual(kinds(p), []stepKind{stepDelete, stepCreate}) {
			t.Fatalf("steps %v, want the bearer released then created anew", kinds(p))
		}
	})
	t.Run("filter limit", func(t *testing.T) {
		var flows []policy.Flow
		for i := uint16(0); i < 15; i++ {
			flows = append(flows, flow(1000+i))
		}
		full := rule("full", 1, 2, flows...)
		full.HasPrecedence, full.Precedence = true, 1
		extra := rule("extra", 1, 2, flow(3000))
		p := planBinding(defKey, []policy.DynamicRule{extra, full}, nil, nil)
		if !reflect.DeepEqual(p.fail, []string{"extra"}) || len(p.steps) != 1 || len(p.steps[0].add) != 1 {
			t.Fatalf("fail %v steps %+v", p.fail, p.steps)
		}
	})
	t.Run("attempted steps are skipped", func(t *testing.T) {
		p := planBinding(defKey, []policy.DynamicRule{voice, signal}, nil, nil)
		att := map[string]bool{p.steps[0].id(): true}
		if s := p.next(att); s == nil || s.id() == p.steps[0].id() {
			t.Fatal("next returned an attempted step")
		}
		att[p.steps[1].id()] = true
		if p.next(att) != nil {
			t.Fatal("next returned a step after all were attempted")
		}
	})
}

func TestRuleOrder(t *testing.T) {
	a := policy.DynamicRule{Name: "a"}
	b := policy.DynamicRule{Name: "b", HasPrecedence: true, Precedence: 20}
	c := policy.DynamicRule{Name: "c", HasPrecedence: true, Precedence: 10}
	d := policy.DynamicRule{Name: "d", HasPrecedence: true, Precedence: 10}
	rs := []policy.DynamicRule{a, b, d, c}
	ruleOrder(rs)
	if got := ruleNames(rs); !reflect.DeepEqual(got, []string{"c", "d", "b", "a"}) {
		t.Fatalf("order %v (TS 29.212 §5.3.11: lower Precedence first; without one last)", got)
	}
}

func TestPacketFilters(t *testing.T) {
	r1 := rule("r1", 1, 2, flow(1), flow(2))
	r1.HasPrecedence, r1.Precedence = true, 10
	r2 := rule("r2", 1, 2, flow(3))
	r2.HasPrecedence, r2.Precedence = true, 5000 // clamped
	usedIDs := map[uint8]bool{1: true}
	usedPrec := map[uint8]bool{10: true}
	br, fs, err := packetFilters([]policy.DynamicRule{r1, r2}, usedIDs, usedPrec)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(br[0].FilterIDs, []uint8{2, 3}) || !reflect.DeepEqual(br[1].FilterIDs, []uint8{4}) {
		t.Fatalf("IDs %v %v, want the lowest free", br[0].FilterIDs, br[1].FilterIDs)
	}
	if !reflect.DeepEqual(br[0].Precedences, []uint8{11, 12}) || br[1].Precedences[0] != maxFilterPrecedence {
		t.Fatalf("precedences %v %v", br[0].Precedences, br[1].Precedences)
	}
	if len(fs) != 3 || fs[0].ID != 2 || fs[0].RemotePortLo != 1 || fs[2].Precedence != maxFilterPrecedence {
		t.Fatalf("TFT filters %+v", fs)
	}
	// Precedence space exhausted.
	all := map[uint8]bool{}
	for p := minFilterPrecedence; p <= maxFilterPrecedence; p++ {
		all[uint8(p)] = true
	}
	if _, _, err := packetFilters([]policy.DynamicRule{r1}, map[uint8]bool{}, all); err == nil {
		t.Fatal("no error with every precedence in use")
	}
}

func TestBearerQoSAndFilters(t *testing.T) {
	g := policy.BindingKey{QCI: 1, PL: 2}
	r1 := policy.DynamicRule{HasGBR: true, GBRULKbps: 10, GBRDLKbps: 20, HasMBR: true, MBRULKbps: 30, MBRDLKbps: 40}
	r2 := policy.DynamicRule{HasGBR: true, GBRULKbps: 1, GBRDLKbps: 2, HasMBR: true, MBRULKbps: 3, MBRDLKbps: 4}
	if q := bearerQoS(g, []policy.DynamicRule{r1, r2}); !q.HasGBR || q.GBRUL != 11 || q.GBRDL != 22 || q.MBRUL != 33 || q.MBRDL != 44 {
		t.Fatalf("GBR sums %+v (TS 29.212 §4.5.5.3)", q)
	}
	if q := bearerQoS(policy.BindingKey{QCI: 5}, []policy.DynamicRule{r1}); q.HasGBR || q.HasMBR || q.MBRUL != 0 {
		t.Fatalf("non-GBR QoS %+v, want zero (TS 29.274 §8.15)", q)
	}
	up := policy.Flow{Direction: tft.DirectionUplink, HasProtocol: true, Protocol: 6, RemotePortLo: 443, RemotePortHi: 443}
	dn := policy.Flow{Direction: tft.DirectionDownlink, Protocol: 17, HasProtocol: true, Remote: netip.MustParsePrefix("198.51.100.0/24"),
		RemotePortLo: 30000, RemotePortHi: 30010, LocalPortLo: 40000, LocalPortHi: 40000}
	br := []session.BoundRule{{Rule: policy.DynamicRule{Flows: []policy.Flow{up, dn}}, FilterIDs: []uint8{3, 4}, Precedences: []uint8{20, 21}}}
	dl := downlinkFilters(br)
	if len(dl) != 1 || dl[0].ID != 4 || dl[0].Precedence != 21 {
		t.Fatalf("downlink filters %+v, want only the downlink one", dl)
	}
	if s := dl[0].SDF; s.Protocol != 17 || s.Remote != dn.Remote || s.RemotePort != 30000 || s.RemotePortHigh != 30010 || s.LocalPort != 40000 || s.LocalPortHigh != 0 {
		t.Fatalf("SDF %+v", s)
	}
	b := session.DedicatedBearer{Slot: 3, QCI: 1, Rules: br}
	if sl := bearerSlot(b); sl.Slot != 3 || !sl.GBR || !reflect.DeepEqual(sl.FilterIDs, []uint8{4}) {
		t.Fatalf("bearerSlot %+v", sl)
	}
}

func TestNeedsDedicated(t *testing.T) {
	cases := []struct {
		r    policy.DynamicRule
		want bool
	}{
		{policy.DynamicRule{}, false},
		{rule("gbr", 1, 2), true},
		{rule("same", 9, 8), false},
		{rule("otherQCI", 8, 8), true},
		{rule("otherARP", 9, 7), true},
	}
	for _, c := range cases {
		if got := needsDedicated(c.r, defKey); got != c.want {
			t.Errorf("%s: %v, want %v", c.r.Name, got, c.want)
		}
	}
}
