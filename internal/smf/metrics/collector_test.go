package metrics_test

import (
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	smfmetrics "vectorcore-upf/internal/smf/metrics"
	"vectorcore-upf/internal/smf/session"
)

type fakeSessionSource struct {
	sessions []*session.Session
}

func (f *fakeSessionSource) All() []*session.Session { return f.sessions }

// gatherGaugeValue returns the value of a no-label gauge metric by name,
// failing the test if it isn't found exactly once.
func gatherGaugeValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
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
				return m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("metric %q not found", name)
	return 0
}

func TestCollector_SessionInfoAndCount(t *testing.T) {
	src := &fakeSessionSource{sessions: []*session.Session{
		{
			IMSI: "001010000000001", APN: "internet", UEIP: netip.MustParseAddr("10.45.0.5"),
			DefaultEBI: 5, SGWControlFTEID: session.FTEID{TEID: 0x1111}, SMFControlTEID: 0x2222,
		},
	}}
	c := smfmetrics.New(src, func() bool { return true })
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	if got := gatherGaugeValue(t, reg, "vectorcore_smf_sessions_active"); got != 1 {
		t.Fatalf("vectorcore_smf_sessions_active = %v, want 1", got)
	}
	if got := gatherGaugeValue(t, reg, "vectorcore_smf_pfcp_peer_up"); got != 1 {
		t.Fatalf("vectorcore_smf_pfcp_peer_up = %v, want 1", got)
	}

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	found := false
	for _, mf := range mfs {
		if mf.GetName() != "vectorcore_smf_session_info" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["imsi"] == "001010000000001" && labels["apn"] == "internet" && labels["ue_ip"] == "10.45.0.5" &&
				labels["default_ebi"] == "5" && labels["sgw_c_teid"] == "4369" && labels["smf_teid"] == "8738" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("vectorcore_smf_session_info did not carry the expected labels")
	}
}

func TestCollector_PeerDown(t *testing.T) {
	src := &fakeSessionSource{}
	c := smfmetrics.New(src, func() bool { return false })
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	if got := gatherGaugeValue(t, reg, "vectorcore_smf_pfcp_peer_up"); got != 0 {
		t.Fatalf("vectorcore_smf_pfcp_peer_up = %v, want 0", got)
	}
	if got := gatherGaugeValue(t, reg, "vectorcore_smf_sessions_active"); got != 0 {
		t.Fatalf("vectorcore_smf_sessions_active = %v, want 0", got)
	}
}

// Audit M-1: per-session Secondary RAT octets, one series per RAT Type and
// direction.
func TestCollector_SecondaryRATUsage(t *testing.T) {
	src := &fakeSessionSource{sessions: []*session.Session{{
		IMSI: "001010000000001", APN: "internet", DefaultEBI: 5,
		SecondaryRATUsage: []session.SecondaryRATUsage{{RATType: 0, UL: 300, DL: 4000}, {RATType: 1, UL: 1, DL: 2}},
	}}}
	reg := prometheus.NewRegistry()
	reg.MustRegister(smfmetrics.New(src, func() bool { return true }))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "vectorcore_smf_session_secondary_rat_octets" {
			continue
		}
		for _, m := range mf.GetMetric() {
			l := map[string]string{}
			for _, p := range m.GetLabel() {
				l[p.GetName()] = p.GetValue()
			}
			got[l["rat"]+"/"+l["direction"]] = m.GetGauge().GetValue()
		}
	}
	want := map[string]float64{"nr/uplink": 300, "nr/downlink": 4000, "unlicensed/uplink": 1, "unlicensed/downlink": 2}
	if len(got) != len(want) {
		t.Fatalf("series %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("series %v, want %v", got, want)
		}
	}
}
