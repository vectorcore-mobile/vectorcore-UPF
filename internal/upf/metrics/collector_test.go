package metrics_test

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	upfmetrics "vectorcore-upf/internal/upf/metrics"
	"vectorcore-upf/internal/upf/pfcpserver"
)

type fakeSessionSource struct {
	sessions []*pfcpserver.Session
	peers    []string
}

func (f *fakeSessionSource) All() []*pfcpserver.Session { return f.sessions }
func (f *fakeSessionSource) AssociatedPeers() []string  { return f.peers }

type fakeStatsReader struct {
	byCounter map[uint32][2]uint64 // counterID -> {packets, bytes}
}

func (f *fakeStatsReader) ReadStats(counterID uint32) (packets, bytes uint64, ok bool) {
	v, found := f.byCounter[counterID]
	if !found {
		return 0, 0, false
	}
	return v[0], v[1], true
}

func gatherGaugeValue(t *testing.T, reg *prometheus.Registry, name string) (float64, bool) {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if len(m.GetLabel()) == 0 {
				if mf.GetType().String() == "COUNTER" {
					return m.GetCounter().GetValue(), true
				}
				return m.GetGauge().GetValue(), true
			}
		}
	}
	return 0, false
}

func TestCollector_SessionAndRuleCounts(t *testing.T) {
	sess := &pfcpserver.Session{
		UPSEID: 42,
		PDRs: map[uint16]*pfcpserver.PDR{
			1: {ID: 1, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: 0xAAAA, FARID: 1},
			2: {ID: 2, SourceInterface: pfcpie.InterfaceCore, FARID: 2},
		},
		FARs: map[uint32]*pfcpserver.FAR{1: {ID: 1}, 2: {ID: 2}},
	}
	src := &fakeSessionSource{sessions: []*pfcpserver.Session{sess}, peers: []string{"127.0.0.1:8805"}}
	c := upfmetrics.New(src, nil, nil) // no dataplane attached
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	if got, ok := gatherGaugeValue(t, reg, "vectorcore_upf_pfcp_sessions_active"); !ok || got != 1 {
		t.Fatalf("vectorcore_upf_pfcp_sessions_active = %v,%v, want 1,true", got, ok)
	}
	if got, ok := gatherGaugeValue(t, reg, "vectorcore_upf_pdrs_active"); !ok || got != 2 {
		t.Fatalf("vectorcore_upf_pdrs_active = %v,%v, want 2,true", got, ok)
	}
	if got, ok := gatherGaugeValue(t, reg, "vectorcore_upf_fars_active"); !ok || got != 2 {
		t.Fatalf("vectorcore_upf_fars_active = %v,%v, want 2,true", got, ok)
	}
}

func TestCollector_NoDataplaneOmitsCounters(t *testing.T) {
	sess := &pfcpserver.Session{
		UPSEID: 42,
		PDRs:   map[uint16]*pfcpserver.PDR{1: {ID: 1, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: 0xAAAA}},
		FARs:   map[uint32]*pfcpserver.FAR{},
	}
	src := &fakeSessionSource{sessions: []*pfcpserver.Session{sess}}
	c := upfmetrics.New(src, nil, nil)
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	if _, ok := gatherGaugeValue(t, reg, "vectorcore_upf_uplink_packets_total"); ok {
		t.Fatal("vectorcore_upf_uplink_packets_total was emitted with no dataplane attached, want omitted")
	}
}

func TestCollector_ULDLCountersFromStatsReader(t *testing.T) {
	sess := &pfcpserver.Session{
		UPSEID: 42,
		PDRs: map[uint16]*pfcpserver.PDR{
			1: {ID: 1, SourceInterface: pfcpie.InterfaceAccess, LocalTEID: 0xAAAA},
			2: {ID: 2, SourceInterface: pfcpie.InterfaceCore},
		},
		FARs: map[uint32]*pfcpserver.FAR{},
	}
	src := &fakeSessionSource{sessions: []*pfcpserver.Session{sess}}
	ruleCounterID := func(upSEID uint64, pdrID uint16) uint32 { return uint32(upSEID)*100 + uint32(pdrID) }
	stats := &fakeStatsReader{byCounter: map[uint32][2]uint64{
		4201: {10, 1000}, // UL: upSEID=42, pdrID=1
		4202: {20, 2000}, // DL: upSEID=42, pdrID=2
	}}
	c := upfmetrics.New(src, stats, ruleCounterID)
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	values := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			values[mf.GetName()] = m.GetCounter().GetValue()
		}
	}
	if values["vectorcore_upf_uplink_packets_total"] != 10 {
		t.Fatalf("uplink packets = %v, want 10", values["vectorcore_upf_uplink_packets_total"])
	}
	if values["vectorcore_upf_uplink_bytes_total"] != 1000 {
		t.Fatalf("uplink bytes = %v, want 1000", values["vectorcore_upf_uplink_bytes_total"])
	}
	if values["vectorcore_upf_downlink_packets_total"] != 20 {
		t.Fatalf("downlink packets = %v, want 20", values["vectorcore_upf_downlink_packets_total"])
	}
	if values["vectorcore_upf_downlink_bytes_total"] != 2000 {
		t.Fatalf("downlink bytes = %v, want 2000", values["vectorcore_upf_downlink_bytes_total"])
	}
}
