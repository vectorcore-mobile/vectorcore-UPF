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

// EnrichmentConfig configures Stage F Phase 14b's AF_XDP header-
// enrichment runtime (internal/upf/enrichrunner). Enabled defaults to
// false: no AF_XDP socket is opened and no veth re-injection interface is
// touched unless an operator explicitly turns this on — matching this
// project's other opt-in runtime components. AccessInterface/QueueID
// identify where ebpf/xdp_upf_gtpu.c's ACTION_ENRICH redirects frames
// (the RX side, upf_enrich_xsks_map); LoopbackVethLocal/LoopbackVethPeer
// name a pre-provisioned veth pair (this component does not create or
// tear down network topology itself, matching how this project's own
// SGi/S5-U interfaces are pre-provisioned by deployment tooling, not
// invented at runtime — see internal/dataplane/bpf's own interface
// handling for the same convention) whose peer end must already have
// this UPF's XDP program attached (so re-injected, already-enriched
// frames get the exact same FIB/DSCP/counter treatment as any other
// uplink flow — see struct upf_config's enrich_loopback_ifindex doc
// comment in ebpf/xdp_upf_gtpu.c for why this is required, not optional).
type EnrichmentConfig struct {
	Enabled           bool   `yaml:"enabled"`
	AccessInterface   string `yaml:"access_interface"`
	QueueID           int    `yaml:"queue_id"`
	LoopbackVethLocal string `yaml:"loopback_veth_local"`
	LoopbackVethPeer  string `yaml:"loopback_veth_peer"`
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
	UnknownTEID   string `yaml:"unknown_teid"`
	MapMaxEntries int    `yaml:"map_max_entries"`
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
		PFCP: PFCPConfig{Listen: "0.0.0.0:8805"},
		Dataplane: DataplaneConfig{
			DriverMode:    "xdp-generic",
			UnknownTEID:   "punt",
			MapMaxEntries: 65536,
			AttachOnStart: true,
			CleanupOnExit: true,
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
	if c.Enrichment.Enabled {
		if c.Enrichment.AccessInterface == "" {
			return fmt.Errorf("enrichment.access_interface must be set when enrichment.enabled is true")
		}
		if c.Enrichment.LoopbackVethLocal == "" || c.Enrichment.LoopbackVethPeer == "" {
			return fmt.Errorf("enrichment.loopback_veth_local and enrichment.loopback_veth_peer must both be set when enrichment.enabled is true")
		}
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
