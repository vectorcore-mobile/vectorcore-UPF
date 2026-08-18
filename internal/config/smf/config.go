// Package smfconfig loads SMF (control-plane) configuration.
//
// This is bootstrap-phase scaffolding: only the fields needed to start the
// process (identity, logging, API, metrics, shutdown) are defined here.
// GTPv2-C (the S5/S8-C access front-end, playing the role TS 29.274 calls
// PGW-C toward an LTE SGW), PFCP, APN, and IPv4 pool configuration are
// added in the phase that implements them, per CLAUDE.md's mandatory phase
// process.
package smfconfig

import (
	"fmt"
	"net/netip"
	"os"

	"gopkg.in/yaml.v3"
)

const DefaultPath = "/etc/vectorcore/upf/smf.yaml"

type Config struct {
	SMF      SMFConfig      `yaml:"smf"`
	GTPC     GTPCConfig     `yaml:"gtpc"`
	APNs     []APNConfig    `yaml:"apns"`
	PFCP     PFCPConfig     `yaml:"pfcp"`
	QoS      QoSConfig      `yaml:"qos"`
	Logging  LoggingConfig  `yaml:"logging"`
	API      APIConfig      `yaml:"api"`
	Metrics  MetricsConfig  `yaml:"metrics"`
	Shutdown ShutdownConfig `yaml:"shutdown"`
}

// APNConfig is one APN profile. Per CLAUDE.md rule C2, the SMF (unlike
// the APN-agnostic SGW) legitimately owns APN configuration.
type APNConfig struct {
	Name string `yaml:"name"`
	// IPv4Pool is a CIDR (e.g. "10.45.0.0/16") the SMF allocates UE IPv4
	// addresses from for sessions on this APN.
	IPv4Pool string `yaml:"ipv4_pool"`
	// NetworkInstance is the PFCP Network Instance identifier (TS 29.244
	// Rel-15 §8.2.4) sent to the UPF so it can resolve which local SGi
	// interface this APN's traffic uses — see the Phase 4 fix-up addendum
	// in docs/compliance/phase4-xdp-ebpf-dataplane.md. Not a Linux
	// interface name: the SMF may run on a different host than the UPF,
	// which owns that mapping in its own upf.yaml. Defaults to Name if
	// empty (NetworkInstance() resolves this).
	NetworkInstance string `yaml:"network_instance"`
	// DNS is this APN's DNS server IPv4 address list (primary first,
	// optionally a second), offered in the response PCO container per TS
	// 24.008 §10.5.6.3.1 container ID 0x000D ("DNS Server IPv4 Address")
	// when the UE's request PCO contains the corresponding Request
	// container (0x000D, "DNS Server IPv4 Address Request") — Stage A
	// Phase 5. Optional: an APN with no DNS configured simply omits the
	// container from the response (see internal/gtpv2/pco).
	DNS []string `yaml:"dns"`
	// MTU is this APN's IPv4 link MTU in octets, offered in the response
	// PCO container per TS 24.008 §10.5.6.3.1 container ID 0x0010 ("IPv4
	// Link MTU") when requested (0x0010, "IPv4 Link MTU Request") — Stage
	// A Phase 5. 0 (default) means "not offered" — the spec places no
	// numeric range on this field; this project rejects an implausible
	// configured value (see validate()) as a config-sanity check, not a
	// spec requirement.
	MTU int `yaml:"mtu"`
}

// NetworkInstance returns the APN's Network Instance identifier, defaulting
// to Name when network_instance is not set in config.
func (a APNConfig) NetworkInstanceOrName() string {
	if a.NetworkInstance != "" {
		return a.NetworkInstance
	}
	return a.Name
}

// PFCPConfig configures the SMF's PFCP client toward the UPF (Stage A
// Phase 3, internal/smf/pfcpclient / internal/smf/dataplane.PFCPProvisioner
// — replaces the Phase 2 dataplane.StubProvisioner's static
// upf_s5u_address per CLAUDE.md rule C21).
type PFCPConfig struct {
	// Listen is this SMF's own PFCP UDP bind address.
	Listen string `yaml:"listen"`
	// UPFAddr is the UPF's PFCP listen address (host:port).
	UPFAddr   string        `yaml:"upf_addr"`
	Timers    PFCPTimers    `yaml:"timers"`
	Heartbeat PFCPHeartbeat `yaml:"heartbeat"`
}

type PFCPTimers struct {
	// T1ResponseSeconds is the T1 retransmission interval per TS 29.244
	// Rel-15 §7.6 (implementation-defined, not spec-fixed).
	T1ResponseSeconds int `yaml:"t1_response_seconds"`
	// N1Requests is the N1 retransmission count per TS 29.244 Rel-15 §7.6.
	N1Requests int `yaml:"n1_requests"`
}

type PFCPHeartbeat struct {
	IntervalSeconds int `yaml:"interval_seconds"`
}

// GTPCConfig configures the GTPv2-C S5/S8-C access front-end (the role TS
// 29.274 calls PGW-C toward an LTE SGW). Stage A Phase 1 only needs the
// UDP listen address and the T3-RESPONSE/N3-REQUESTS retransmission
// parameters (TS 29.274 Rel-15 §7.6 — implementation-defined, not
// spec-fixed values); session-lifecycle-specific config arrives with that
// phase.
type GTPCConfig struct {
	S5C S5CConfig `yaml:"s5c"`
}

type S5CConfig struct {
	Listen string       `yaml:"listen"`
	Timers TimersConfig `yaml:"timers"`
}

type TimersConfig struct {
	// T3ResponseSeconds is the T3-RESPONSE retransmission interval per TS
	// 29.274 Rel-15 §7.6.
	T3ResponseSeconds int `yaml:"t3_response_seconds"`
	// N3Requests is the N3-REQUESTS retransmission count per TS 29.274
	// Rel-15 §7.6.
	N3Requests int `yaml:"n3_requests"`
}

// QoSConfig configures outer-packet DSCP marking. Not a 3GPP wire-format
// concern; matches vectorcore-sgw's qos.outer_marking config shape.
type QoSConfig struct {
	OuterMarking OuterMarkingConfig `yaml:"outer_marking"`
}

type OuterMarkingConfig struct {
	GTPC DSCPConfig `yaml:"gtpc"`
}

type DSCPConfig struct {
	Enabled bool `yaml:"enabled"`
	DSCP    int  `yaml:"dscp"`
}

type SMFConfig struct {
	NodeID string     `yaml:"node_id"`
	PLMN   PLMNConfig `yaml:"plmn"`
	// StateDir is the directory for persisted runtime state (e.g., recovery counter,
	// SQLite session/lease store). Defaults to /var/lib/vectorcore-upf if empty.
	StateDir string `yaml:"state_dir"`
	// ControlPlaneIP is the control-plane IP advertised in Sender F-TEID IEs on the
	// GTPv2-C S5/S8-C access front-end per TS 29.274 §8.22. If empty, it must be
	// derived from the S5/S8-C listen address once that binding is configured.
	ControlPlaneIP string `yaml:"control_plane_ip"`
}

type PLMNConfig struct {
	MCC string `yaml:"mcc"`
	MNC string `yaml:"mnc"`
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
		GTPC: GTPCConfig{
			S5C: S5CConfig{
				Listen: "0.0.0.0:2123",
				Timers: TimersConfig{T3ResponseSeconds: 3, N3Requests: 5},
			},
		},
		PFCP: PFCPConfig{
			Listen:    "0.0.0.0:8805",
			Timers:    PFCPTimers{T1ResponseSeconds: 3, N1Requests: 5},
			Heartbeat: PFCPHeartbeat{IntervalSeconds: 10},
		},
		Logging:  LoggingConfig{Level: "info"},
		API:      APIConfig{Listen: "0.0.0.0:8080"},
		Metrics:  MetricsConfig{Listen: "0.0.0.0:9090"},
		Shutdown: ShutdownConfig{TimeoutSeconds: 5},
	}
}

func (c *Config) validate() error {
	if c.SMF.NodeID == "" {
		return fmt.Errorf("smf.node_id must be set")
	}
	if c.GTPC.S5C.Listen == "" {
		return fmt.Errorf("gtpc.s5c.listen must be set")
	}
	if c.GTPC.S5C.Timers.T3ResponseSeconds <= 0 {
		return fmt.Errorf("gtpc.s5c.timers.t3_response_seconds must be positive")
	}
	if c.GTPC.S5C.Timers.N3Requests <= 0 {
		return fmt.Errorf("gtpc.s5c.timers.n3_requests must be positive")
	}
	if c.SMF.ControlPlaneIP == "" {
		return fmt.Errorf("smf.control_plane_ip must be set")
	}
	if addr, err := netip.ParseAddr(c.SMF.ControlPlaneIP); err != nil || !addr.Is4() {
		return fmt.Errorf("smf.control_plane_ip %q must be a valid IPv4 address", c.SMF.ControlPlaneIP)
	}
	if c.QoS.OuterMarking.GTPC.Enabled && (c.QoS.OuterMarking.GTPC.DSCP < 0 || c.QoS.OuterMarking.GTPC.DSCP > 63) {
		return fmt.Errorf("qos.outer_marking.gtpc.dscp must be in range 0-63")
	}
	if len(c.APNs) == 0 {
		return fmt.Errorf("at least one apns entry must be configured")
	}
	seen := make(map[string]struct{}, len(c.APNs))
	for _, apn := range c.APNs {
		if apn.Name == "" {
			return fmt.Errorf("apns: name must be set")
		}
		if _, dup := seen[apn.Name]; dup {
			return fmt.Errorf("apns: duplicate name %q", apn.Name)
		}
		seen[apn.Name] = struct{}{}
		if _, err := netip.ParsePrefix(apn.IPv4Pool); err != nil {
			return fmt.Errorf("apns: %q ipv4_pool %q: %w", apn.Name, apn.IPv4Pool, err)
		}
		if len(apn.DNS) > 2 {
			return fmt.Errorf("apns: %q dns: at most 2 servers supported this phase, got %d", apn.Name, len(apn.DNS))
		}
		for _, d := range apn.DNS {
			if addr, err := netip.ParseAddr(d); err != nil || !addr.Is4() {
				return fmt.Errorf("apns: %q dns entry %q must be a valid IPv4 address", apn.Name, d)
			}
		}
		// 68 = RFC 791's minimum IPv4 MTU; 65535 = the TS 24.008 field's
		// 2-octet ceiling. Not spec-mandated bounds, just config sanity.
		if apn.MTU != 0 && (apn.MTU < 68 || apn.MTU > 65535) {
			return fmt.Errorf("apns: %q mtu %d must be 0 (unset) or in range 68-65535", apn.Name, apn.MTU)
		}
	}
	if c.PFCP.Listen == "" {
		return fmt.Errorf("pfcp.listen must be set")
	}
	if c.PFCP.UPFAddr == "" {
		return fmt.Errorf("pfcp.upf_addr must be set")
	}
	if c.PFCP.Timers.T1ResponseSeconds <= 0 {
		return fmt.Errorf("pfcp.timers.t1_response_seconds must be positive")
	}
	if c.PFCP.Timers.N1Requests <= 0 {
		return fmt.Errorf("pfcp.timers.n1_requests must be positive")
	}
	if c.PFCP.Heartbeat.IntervalSeconds <= 0 {
		return fmt.Errorf("pfcp.heartbeat.interval_seconds must be positive")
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
	return nil
}
