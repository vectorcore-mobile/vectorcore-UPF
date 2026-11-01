// Package upfconfig loads UPF (user-plane control agent) configuration.
//
// This is bootstrap-phase scaffolding: only the fields needed to start the
// process (identity, logging, API, metrics, shutdown) are defined here.
// PFCP and the XDP/eBPF dataplane are added in the phase that implements
// them, per CLAUDE.md's mandatory phase process.
package upfconfig

import (
	"fmt"
	"net/netip"
	"os"

	"gopkg.in/yaml.v3"
)

const DefaultPath = "/etc/vectorcore/upf/upf.yaml"

type Config struct {
	UPF        UPFConfig        `yaml:"upf"`
	PFCP       PFCPConfig       `yaml:"pfcp"`
	Dataplane  DataplaneConfig  `yaml:"dataplane"`
	Logging    LoggingConfig    `yaml:"logging"`
	API        APIConfig        `yaml:"api"`
	Metrics    MetricsConfig    `yaml:"metrics"`
	Shutdown   ShutdownConfig   `yaml:"shutdown"`
	Charging   ChargingConfig   `yaml:"charging"`
	Enrichment EnrichmentConfig `yaml:"enrichment"`
}

// EnrichmentConfig configures the header-enrichment runtime
// (internal/upf/enrichrunner). Enabled defaults to false: nothing is
// opened unless an operator explicitly turns this on — matching this
// project's other opt-in runtime components. No interface, queue, or
// veth pair is configured here — the transport redesign (see
// docs/compliance/header-enrichment-ringbuf-live-frames.md, superseding
// Stage F Phase 14b/14c's AF_XDP+veth mechanism) moves both legs of the
// proxy round trip onto mechanisms that need no dedicated network
// topology: BPF ring buffers (RX) and
// BPF_PROG_RUN(BPF_F_TEST_XDP_LIVE_FRAMES) against the already-loaded XDP
// program(s), re-injected via this UPF's existing S5/S8-U interface
// (dataplane.s5u_ifname) rather than a separate enrichment-only
// interface.
type EnrichmentConfig struct {
	Enabled bool `yaml:"enabled"`
}

// ChargingConfig controls URR usage-report polling (Stage C Phase 10,
// internal/upf/pfcpserver.RunURRPolling) — see that method's doc comment
// for the polling/reporting model.
type ChargingConfig struct {
	// URRPollIntervalSeconds is how often this UPF checks every session's
	// URR byte counters against their configured Volume Quota. Defaults
	// to 10 if 0 (Default()).
	URRPollIntervalSeconds int `yaml:"urr_poll_interval_seconds"`
}

// DataplaneConfig configures the XDP/eBPF dataplane (Stage A Phase 4,
// internal/dataplane/bpf). Field shape mirrors vectorcore-sgw's SGW-U
// `dataplane` config (configs/sgw-u.yaml) where it fits this UPF's needs —
// uplink/downlink S5/S8-U + SGi instead of S1-U + S5/S8-U.
type DataplaneConfig struct {
	// S5UIfname is the Linux interface name for S5/S8-U (GTP-U toward the
	// SGW-U). Single/shared across all sessions — see the Phase 4 fix-up
	// addendum in docs/compliance/phase4-xdp-ebpf-dataplane.md for why
	// only the SGi side needs multiple interfaces in this phase.
	S5UIfname string `yaml:"s5u_ifname"`
	// SGiInterfaces is this UPF's local map from PFCP Network Instance
	// identifier (TS 29.244 §8.2.4, matching an APN's smf.yaml
	// network_instance) to the actual local Linux SGi interface for that
	// APN — a VLAN sub-interface or a dedicated ethX are each a distinct
	// netdevice XDP must be separately attached to. This is UPF-local
	// infrastructure config, deliberately not driven by the SMF (which
	// may run on a different host and know nothing about this UPF's NICs)
	// — see docs/compliance/phase4-xdp-ebpf-dataplane.md's fix-up
	// addendum. May list the same Ifname more than once (e.g. distinct
	// Network Instances sharing one physical NIC); the loader dedups by
	// resolved ifindex before attaching.
	SGiInterfaces []SGiInterfaceConfig `yaml:"sgi_interfaces"`
	// DriverMode is xdp-generic (default — works in VM/sandboxed
	// environments), xdp-native, or xdp-offload.
	DriverMode string `yaml:"driver_mode"`
	// UnknownTEID is "punt" (XDP_PASS to the normal kernel stack, the
	// default) or "drop" for an uplink G-PDU whose TEID has no installed
	// rule.
	UnknownTEID string `yaml:"unknown_teid"`
	// ErrorIndicationHoldoffSeconds is how long after start-up no GTP-U
	// Error Indication is sent for a G-PDU with no context (audit H-1, TS
	// 23.007 Rel-15 §17.1b.1: "a configurable period after an PGW-U
	// restart"). 0 sends them from the start.
	ErrorIndicationHoldoffSeconds int `yaml:"error_indication_holdoff_seconds"`
	MapMaxEntries                 int `yaml:"map_max_entries"`
	// AttachOnStart controls whether the UPF attaches the XDP program at
	// startup. False lets the PFCP control plane run without a working
	// dataplane — useful for environments that cannot load BPF programs
	// (see docs/compliance/phase4-xdp-ebpf-dataplane.md).
	AttachOnStart bool               `yaml:"attach_on_start"`
	CleanupOnExit bool               `yaml:"cleanup_on_exit"`
	QoS           DataplaneQoSConfig `yaml:"qos"`
}

type DataplaneQoSConfig struct {
	Enabled bool `yaml:"enabled"`
	DSCP    int  `yaml:"dscp"`
}

// SGiInterfaceConfig binds one PFCP Network Instance identifier to the
// local Linux interface that carries that instance's SGi traffic.
type SGiInterfaceConfig struct {
	NetworkInstance string `yaml:"network_instance"`
	Ifname          string `yaml:"ifname"`
}

// SGiIfnames returns the configured SGi interface names (may contain
// duplicates — callers that attach XDP must dedup by resolved ifindex, not
// by name, since two names can resolve to the same netdevice).
func (d DataplaneConfig) SGiIfnames() []string {
	names := make([]string, 0, len(d.SGiInterfaces))
	for _, s := range d.SGiInterfaces {
		names = append(names, s.Ifname)
	}
	return names
}

// SGiNetworkInstances returns the set of Network Instance identifiers this
// UPF has a local SGi interface configured for, for
// pfcpserver.Server.SetSupportedNetworkInstances.
func (d DataplaneConfig) SGiNetworkInstances() []string {
	names := make([]string, 0, len(d.SGiInterfaces))
	for _, s := range d.SGiInterfaces {
		names = append(names, s.NetworkInstance)
	}
	return names
}

type UPFConfig struct {
	NodeID string `yaml:"node_id"`
}

// PFCPConfig configures the UPF's PFCP server (Stage A Phase 3,
// internal/upf/pfcpserver).
type PFCPConfig struct {
	// Listen is this UPF's PFCP UDP bind address.
	Listen string `yaml:"listen"`
	// NodeIP is this UPF's Node ID / F-SEID / F-TEID address, advertised
	// to the SMF over PFCP. Also the S5/S8-U GTP-U address once Stage A
	// Phase 4 exists.
	NodeIP string `yaml:"node_ip"`
	// Heartbeat drives this UPF's own Heartbeat Requests to each
	// associated SMF (audit H-1, TS 23.007 Rel-15 §17.1A.3).
	Heartbeat PFCPHeartbeatConfig `yaml:"heartbeat"`
}

// PFCPHeartbeatConfig: both values are implementation choices, not 3GPP
// constants. TS 29.244 Rel-15 §6.2.2.2 makes Heartbeat Requests optional
// ("may send"); TS 23.007 Rel-15 §17.1A.3 leaves the unreachability time
// "preconfigured".
type PFCPHeartbeatConfig struct {
	// IntervalSeconds is the time between Heartbeat Requests to each
	// associated SMF.
	IntervalSeconds int `yaml:"interval_seconds"`
	// CPUnreachableSeconds is how long an SMF may leave Heartbeat Requests
	// unanswered before this UPF deletes its sessions and association
	// (§17.1A.3: "not reachable for a preconfigured time").
	CPUnreachableSeconds int `yaml:"cp_unreachable_seconds"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

type APIConfig struct {
	Listen string `yaml:"listen"`
}

type MetricsConfig struct {
	Listen string `yaml:"listen"`
}

type ShutdownConfig struct {
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

func Default() *Config {
	return &Config{
		PFCP: PFCPConfig{Listen: "0.0.0.0:8805", Heartbeat: PFCPHeartbeatConfig{IntervalSeconds: 10, CPUnreachableSeconds: 60}},
		Dataplane: DataplaneConfig{
			DriverMode:                    "xdp-generic",
			UnknownTEID:                   "punt",
			ErrorIndicationHoldoffSeconds: 60,
			MapMaxEntries:                 65536,
			AttachOnStart:                 true,
			CleanupOnExit:                 true,
		},
		Logging:  LoggingConfig{Level: "info"},
		API:      APIConfig{Listen: "0.0.0.0:8081"},
		Metrics:  MetricsConfig{Listen: "0.0.0.0:9091"},
		Shutdown: ShutdownConfig{TimeoutSeconds: 5},
		Charging: ChargingConfig{URRPollIntervalSeconds: 10},
	}
}

func (c *Config) validate() error {
	if c.UPF.NodeID == "" {
		return fmt.Errorf("upf.node_id must be set")
	}
	if c.PFCP.Listen == "" {
		return fmt.Errorf("pfcp.listen must be set")
	}
	if c.PFCP.NodeIP == "" {
		return fmt.Errorf("pfcp.node_ip must be set")
	}
	if addr, err := netip.ParseAddr(c.PFCP.NodeIP); err != nil || !addr.Is4() {
		return fmt.Errorf("pfcp.node_ip %q must be a valid IPv4 address", c.PFCP.NodeIP)
	}
	if c.PFCP.Heartbeat.IntervalSeconds <= 0 {
		return fmt.Errorf("pfcp.heartbeat.interval_seconds must be positive")
	}
	if c.PFCP.Heartbeat.CPUnreachableSeconds < c.PFCP.Heartbeat.IntervalSeconds {
		return fmt.Errorf("pfcp.heartbeat.cp_unreachable_seconds must be at least pfcp.heartbeat.interval_seconds")
	}
	if c.Dataplane.ErrorIndicationHoldoffSeconds < 0 {
		return fmt.Errorf("dataplane.error_indication_holdoff_seconds must not be negative")
	}
	if c.API.Listen == "" {
		return fmt.Errorf("api.listen must be set")
	}
	if c.Metrics.Listen == "" {
		return fmt.Errorf("metrics.listen must be set")
	}
	if c.Shutdown.TimeoutSeconds <= 0 {
		return fmt.Errorf("shutdown.timeout_seconds must be positive")
	}
	if c.Charging.URRPollIntervalSeconds <= 0 {
		return fmt.Errorf("charging.urr_poll_interval_seconds must be positive")
	}
	if c.Dataplane.AttachOnStart {
		if c.Dataplane.S5UIfname == "" {
			return fmt.Errorf("dataplane.s5u_ifname must be set when dataplane.attach_on_start is true")
		}
		if len(c.Dataplane.SGiInterfaces) == 0 {
			return fmt.Errorf("dataplane.sgi_interfaces must have at least one entry when dataplane.attach_on_start is true")
		}
	}
	if c.Enrichment.Enabled && !c.Dataplane.AttachOnStart {
		return fmt.Errorf("dataplane.attach_on_start must be true when enrichment.enabled is true — header enrichment re-injects through the loaded XDP program")
	}
	seenNI := make(map[string]struct{}, len(c.Dataplane.SGiInterfaces))
	for _, s := range c.Dataplane.SGiInterfaces {
		if s.NetworkInstance == "" {
			return fmt.Errorf("dataplane.sgi_interfaces: network_instance must be set")
		}
		if s.Ifname == "" {
			return fmt.Errorf("dataplane.sgi_interfaces: ifname must be set for network_instance %q", s.NetworkInstance)
		}
		if _, dup := seenNI[s.NetworkInstance]; dup {
			return fmt.Errorf("dataplane.sgi_interfaces: duplicate network_instance %q", s.NetworkInstance)
		}
		seenNI[s.NetworkInstance] = struct{}{}
	}
	switch c.Dataplane.DriverMode {
	case "", "xdp-generic", "xdp-native", "xdp-offload":
	default:
		return fmt.Errorf("dataplane.driver_mode %q must be xdp-generic, xdp-native, or xdp-offload", c.Dataplane.DriverMode)
	}
	switch c.Dataplane.UnknownTEID {
	case "", "punt", "drop":
	default:
		return fmt.Errorf("dataplane.unknown_teid %q must be punt or drop", c.Dataplane.UnknownTEID)
	}
	if c.Dataplane.QoS.Enabled && (c.Dataplane.QoS.DSCP < 0 || c.Dataplane.QoS.DSCP > 63) {
		return fmt.Errorf("dataplane.qos.dscp must be in range 0-63")
	}
	return nil
}
