// Package metrics implements the SMF-side Prometheus collector for Stage
// A Phase 6 — the observability fields the Phase 1 handoff's Observability
// section requires this project be able to inspect: subscriber identity,
// APN, UE IP, default bearer, SGW-C/SMF (PGW-C role) TEIDs, SGW-U/UPF
// (PGW-U role) TEIDs, PFCP SEIDs, and PFCP peer status.
//
// Implemented as a custom prometheus.Collector (rather than threading
// counter/gauge updates through every session-mutation call site in
// internal/smf/gtpc) so the session.Manager stays the single source of
// truth read at scrape time — no risk of a metric drifting from actual
// session state because an update call was missed on some code path.
package metrics

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/smf/session"
)

// SessionSource is the seam this collector reads active sessions through
// — implemented by *session.Manager (see its All method).
type SessionSource interface {
	All() []*session.Session
}

// PeerStatusFunc reports whether the SMF's PFCP association with the UPF
// is currently up — implemented by *pfcpclient.Client.Associated.
type PeerStatusFunc func() bool

// Collector is a prometheus.Collector exposing SMF session/peer
// observability.
type Collector struct {
	sessions SessionSource
	peerUp   PeerStatusFunc

	sessionsActive *prometheus.Desc
	sessionInfo    *prometheus.Desc
	pfcpPeerUp     *prometheus.Desc
	secondaryRAT   *prometheus.Desc
}

// New creates a Collector. sessions and peerUp must be non-nil.
func New(sessions SessionSource, peerUp PeerStatusFunc) *Collector {
	return &Collector{
		sessions: sessions,
		peerUp:   peerUp,
		sessionsActive: prometheus.NewDesc(
			"vectorcore_smf_sessions_active",
			"Number of active PDN sessions on this SMF.",
			nil, nil,
		),
		sessionInfo: prometheus.NewDesc(
			"vectorcore_smf_session_info",
			"Per-session identity and endpoint state (constant 1 gauge, one row per active session). "+
				"Per-packet counters are intentionally not labeled by IMSI/session to avoid Prometheus "+
				"cardinality blowup — see internal/upf/metrics for UL/DL packet and byte counters.",
			[]string{"imsi", "apn", "ue_ip", "default_ebi", "sgw_c_teid", "smf_teid", "sgw_u_teid", "upf_teid", "upf_seid"},
			nil,
		),
		pfcpPeerUp: prometheus.NewDesc(
			"vectorcore_smf_pfcp_peer_up",
			"1 if this SMF's PFCP association with the UPF is currently established, 0 otherwise.",
			nil, nil,
		),
		// Audit M-1: the Secondary RAT (e.g. NR) volumes the SGW reported
		// in Modify Bearer (TS 29.274 §8.132), per active session. Not
		// charged yet (audit M-19), so this is the only place they show.
		secondaryRAT: prometheus.NewDesc(
			"vectorcore_smf_session_secondary_rat_octets",
			"Secondary RAT (e.g. NR) octets reported for an active session in Secondary RAT Usage Data Reports (not charged).",
			[]string{"imsi", "apn", "default_ebi", "rat", "direction"},
			nil,
		),
	}
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.sessionsActive
	ch <- c.sessionInfo
	ch <- c.pfcpPeerUp
	ch <- c.secondaryRAT
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	sessions := c.sessions.All()
	ch <- prometheus.MustNewConstMetric(c.sessionsActive, prometheus.GaugeValue, float64(len(sessions)))
	for _, s := range sessions {
		ch <- prometheus.MustNewConstMetric(c.sessionInfo, prometheus.GaugeValue, 1,
			s.IMSI, s.APN, s.UEIP.String(), strconv.Itoa(int(s.DefaultEBI)),
			strconv.FormatUint(uint64(s.SGWControlFTEID.TEID), 10),
			strconv.FormatUint(uint64(s.SMFControlTEID), 10),
			strconv.FormatUint(uint64(s.SGWUserPlaneFTEID.TEID), 10),
			strconv.FormatUint(uint64(s.UPFProvisioned.FTEID.TEID), 10),
			strconv.FormatUint(s.UPFProvisioned.SEID, 10),
		)
		for _, u := range s.SecondaryRATUsage {
			ebi := strconv.Itoa(int(s.DefaultEBI))
			rat := secondaryRATName(u.RATType)
			ch <- prometheus.MustNewConstMetric(c.secondaryRAT, prometheus.GaugeValue, float64(u.UL), s.IMSI, s.APN, ebi, rat, "uplink")
			ch <- prometheus.MustNewConstMetric(c.secondaryRAT, prometheus.GaugeValue, float64(u.DL), s.IMSI, s.APN, ebi, rat, "downlink")
		}
	}
	up := 0.0
	if c.peerUp() {
		up = 1.0
	}
	ch <- prometheus.MustNewConstMetric(c.pfcpPeerUp, prometheus.GaugeValue, up)
}

// secondaryRATName labels a Secondary RAT Type (TS 29.274 Table 8.132-1:
// "NR | 0", "Unlicensed Spectrum | 1", "<spare> | 2-255").
func secondaryRATName(t uint8) string {
	switch t {
	case ie.SecondaryRATTypeNR:
		return "nr"
	case ie.SecondaryRATTypeUnlicensed:
		return "unlicensed"
	}
	return strconv.Itoa(int(t))
}
