// Package metrics implements the UPF-side Prometheus collector for Stage A
// Phase 6 — the handoff's Observability section fields owned by the UPF
// side of the split: PFCP SEIDs, active PDR/FAR/QER state, uplink/downlink
// packet and byte counters, and PFCP peer (association) status. Same
// scrape-time-read-of-authoritative-state design as internal/smf/metrics —
// see that package's doc comment.
package metrics

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	pfcpie "vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// SessionSource is the seam this collector reads active PFCP sessions
// through — implemented by *pfcpserver.Server (see its All method).
type SessionSource interface {
	All() []*pfcpserver.Session
	AssociatedPeers() []string
}

// StatsReader reads a BPF rule's packet/byte counters by counter ID — the
// subset of *bpf.XDPDataplane's interface this collector needs. nil-safe:
// a nil StatsReader (dataplane not attached, e.g. this project's own dev
// sandbox — see docs/compliance/phase4-xdp-ebpf-dataplane.md) means UL/DL
// counters are simply not emitted, not an error.
type StatsReader interface {
	ReadStats(counterID uint32) (packets, bytes uint64, ok bool)
}

// RuleCounterIDFunc returns the counter ID the dataplane compiler
// allocated for a PDR's stats entry (0 if none) — implemented by
// bpf.Compiler.CounterID.
// Passed in (rather than importing internal/dataplane/bpf directly) so
// this package has no compile-time dependency on BPF specifics, matching
// pfcpserver.DataplaneCompiler's own seam-in-the-consumer-package pattern.
type RuleCounterIDFunc func(upSEID uint64, pdrID uint16) uint32

// Collector is a prometheus.Collector exposing UPF PFCP session/rule/peer
// observability.
type Collector struct {
	sessions      SessionSource
	stats         StatsReader // nil if no dataplane attached
	ruleCounterID RuleCounterIDFunc

	sessionsActive *prometheus.Desc
	pdrsActive     *prometheus.Desc
	farsActive     *prometheus.Desc
	pfcpPeerUp     *prometheus.Desc
	ulPackets      *prometheus.Desc
	ulBytes        *prometheus.Desc
	dlPackets      *prometheus.Desc
	dlBytes        *prometheus.Desc
}

// New creates a Collector. sessions must be non-nil; stats/ruleCounterID
// may be nil (see StatsReader's doc comment) — pass both or neither.
func New(sessions SessionSource, stats StatsReader, ruleCounterID RuleCounterIDFunc) *Collector {
	return &Collector{
		sessions:      sessions,
		stats:         stats,
		ruleCounterID: ruleCounterID,
		sessionsActive: prometheus.NewDesc(
			"vectorcore_upf_pfcp_sessions_active",
			"Number of active PFCP sessions on this UPF.",
			nil, nil,
		),
		pdrsActive: prometheus.NewDesc(
			"vectorcore_upf_pdrs_active",
			"Number of active Packet Detection Rules across all sessions.",
			nil, nil,
		),
		farsActive: prometheus.NewDesc(
			"vectorcore_upf_fars_active",
			"Number of active Forwarding Action Rules across all sessions.",
			nil, nil,
		),
		pfcpPeerUp: prometheus.NewDesc(
			"vectorcore_upf_pfcp_peer_up",
			"1 if a PFCP association with peer is currently established, 0 otherwise.",
			[]string{"peer"}, nil,
		),
		ulPackets: prometheus.NewDesc(
			"vectorcore_upf_uplink_packets_total",
			"Uplink packets forwarded, by PFCP session and PDR (from the XDP/eBPF dataplane's per-rule counters).",
			[]string{"up_seid", "pdr_id"}, nil,
		),
		ulBytes: prometheus.NewDesc(
			"vectorcore_upf_uplink_bytes_total",
			"Uplink bytes forwarded, by PFCP session and PDR.",
			[]string{"up_seid", "pdr_id"}, nil,
		),
		dlPackets: prometheus.NewDesc(
			"vectorcore_upf_downlink_packets_total",
			"Downlink packets forwarded, by PFCP session and PDR.",
			[]string{"up_seid", "pdr_id"}, nil,
		),
		dlBytes: prometheus.NewDesc(
			"vectorcore_upf_downlink_bytes_total",
			"Downlink bytes forwarded, by PFCP session and PDR.",
			[]string{"up_seid", "pdr_id"}, nil,
		),
	}
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.sessionsActive
	ch <- c.pdrsActive
	ch <- c.farsActive
	ch <- c.pfcpPeerUp
	ch <- c.ulPackets
	ch <- c.ulBytes
	ch <- c.dlPackets
	ch <- c.dlBytes
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	sessions := c.sessions.All()
	ch <- prometheus.MustNewConstMetric(c.sessionsActive, prometheus.GaugeValue, float64(len(sessions)))

	var pdrCount, farCount int
	for _, sess := range sessions {
		pdrCount += len(sess.PDRs)
		farCount += len(sess.FARs)
		if c.stats == nil || c.ruleCounterID == nil {
			continue
		}
		seidLabel := strconv.FormatUint(sess.UPSEID, 10)
		for _, pdr := range sess.PDRs {
			counterID := c.ruleCounterID(sess.UPSEID, pdr.ID)
			packets, bytes, ok := c.stats.ReadStats(counterID)
			if !ok {
				continue
			}
			pdrLabel := strconv.Itoa(int(pdr.ID))
			// Table 8.2.2-1 / 8.2.24-1: Source Interface Access(0) is an
			// uplink PDR (the SMF's provisioner only ever builds this
			// two-PDR shape — see internal/smf/dataplane.PFCPProvisioner's
			// doc comment); Core(1) is downlink.
			if pdr.SourceInterface == pfcpie.InterfaceAccess {
				ch <- prometheus.MustNewConstMetric(c.ulPackets, prometheus.CounterValue, float64(packets), seidLabel, pdrLabel)
				ch <- prometheus.MustNewConstMetric(c.ulBytes, prometheus.CounterValue, float64(bytes), seidLabel, pdrLabel)
			} else {
				ch <- prometheus.MustNewConstMetric(c.dlPackets, prometheus.CounterValue, float64(packets), seidLabel, pdrLabel)
				ch <- prometheus.MustNewConstMetric(c.dlBytes, prometheus.CounterValue, float64(bytes), seidLabel, pdrLabel)
			}
		}
	}
	ch <- prometheus.MustNewConstMetric(c.pdrsActive, prometheus.GaugeValue, float64(pdrCount))
	ch <- prometheus.MustNewConstMetric(c.farsActive, prometheus.GaugeValue, float64(farCount))

	for _, peer := range c.sessions.AssociatedPeers() {
		ch <- prometheus.MustNewConstMetric(c.pfcpPeerUp, prometheus.GaugeValue, 1, peer)
	}
}
