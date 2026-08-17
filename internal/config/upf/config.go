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
	UPF       UPFConfig       `yaml:"upf"`
	PFCP      PFCPConfig      `yaml:"pfcp"`
	Dataplane DataplaneConfig `yaml:"dataplane"`
	Logging   LoggingConfig   `yaml:"logging"`
	API       APIConfig       `yaml:"api"`
	Metrics   MetricsConfig   `yaml:"metrics"`
	Shutdown  ShutdownConfig  `yaml:"shutdown"`
}

// DataplaneConfig configures the XDP/eBPF dataplane (Stage A Phase 4,
// internal/dataplane/bpf). Field shape mirrors vectorcore-sgw's SGW-U
// `dataplane` config (configs/sgw-u.yaml) where it fits this UPF's needs —
// uplink/downlink S5/S8-U + SGi instead of S1-U + S5/S8-U.
type DataplaneConfig struct {
	// S5UIfname is the Linux interface name for S5/S8-U (GTP-U toward the
	// SGW-U).
	S5UIfname string `yaml:"s5u_ifname"`
	// SGiIfname is the Linux interface name for SGi (routed IPv4 toward
	// the core/Internet). May equal S5UIfname for a single-NIC deployment.
	SGiIfname string `yaml:"sgi_ifname"`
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

type UPFConfig struct {
	NodeID string `yaml:"node_id"`
	// StateDir is the directory for persisted runtime state. Defaults to
	// /var/lib/vectorcore-upf if empty.
	StateDir string `yaml:"state_dir"`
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
	if c.Dataplane.AttachOnStart {
		if c.Dataplane.S5UIfname == "" {
			return fmt.Errorf("dataplane.s5u_ifname must be set when dataplane.attach_on_start is true")
		}
		if c.Dataplane.SGiIfname == "" {
			return fmt.Errorf("dataplane.sgi_ifname must be set when dataplane.attach_on_start is true")
		}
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
