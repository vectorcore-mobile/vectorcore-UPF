package smfconfig_test

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	smfconfig "vectorcore-upf/internal/config/smf"
)

// validConfig returns a Default() config with the fields validate()
// requires beyond the zero-value/Default() baseline filled in (node_id,
// gtpc.s5c.listen — a concrete, non-wildcard IP, since that same address
// now doubles as the advertised control-plane IP — one APN,
// pfcp.upf_addr) so metrics validation can be exercised in isolation
// without an unrelated field tripping validate() first.
func validConfig() *smfconfig.Config {
	cfg := smfconfig.Default()
	cfg.SMF.NodeID = "smf-1"
	cfg.GTPC.S5C.Listen = "10.0.0.1:2123"
	cfg.APNs = []smfconfig.APNConfig{{Name: "internet", IPv4Pool: "10.45.0.0/16"}}
	cfg.PFCP.UPFAddr = "10.0.0.2:8805"
	return cfg
}

// TestLoad_WildcardListenRejected proves gtpc.s5c.listen can never be a
// wildcard bind (0.0.0.0) — this same address doubles as the
// control-plane IP advertised in Sender F-TEID IEs (TS 29.274 §8.22), so
// a wildcard would leave nothing valid to advertise to a peer.
func TestLoad_WildcardListenRejected(t *testing.T) {
	cfg := validConfig()
	cfg.GTPC.S5C.Listen = "0.0.0.0:2123"
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() with gtpc.s5c.listen=0.0.0.0:2123 = nil, want error")
	}
}

// TestLoad_EmptyListenRejected proves gtpc.s5c.listen is still required
// (no default — see Default()'s own comment on why it deliberately
// leaves this unset).
func TestLoad_EmptyListenRejected(t *testing.T) {
	cfg := validConfig()
	cfg.GTPC.S5C.Listen = ""
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() with empty gtpc.s5c.listen = nil, want error")
	}
}

func writeConfig(t *testing.T, cfg *smfconfig.Config) string {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "smf.yaml")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	return path
}

func TestLoad_ValidConfigPasses(t *testing.T) {
	if _, err := smfconfig.Load(writeConfig(t, validConfig())); err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
}

// Stage A Phase 6: metrics.listen must be set (internal/config/smf's new
// MetricsConfig validation).
func TestLoad_MetricsListenRequired(t *testing.T) {
	cfg := validConfig()
	cfg.Metrics.Listen = ""
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() with empty metrics.listen = nil, want error")
	}
}

// Default-path fallback: Default() must ship a non-empty metrics listen
// address, or every unmodified example/deployment config silently fails
// validate().
func TestDefault_MetricsDefaults(t *testing.T) {
	cfg := smfconfig.Default()
	if cfg.Metrics.Listen == "" {
		t.Error("Default().Metrics.Listen is empty, want a bind address")
	}
}

// Stage B Phase 7: apns[].dscp_by_qci values must be a valid DSCP (0-63).
// Promoted out of the removed pcc: block during the local_policy
// restructure — DSCPByQCI is always-on per-APN config now, independent of
// Gx/fallback_local_policy.
func TestLoad_DSCPByQCIOutOfRangeRejected(t *testing.T) {
	cfg := validConfig()
	cfg.APNs[0].DSCPByQCI = map[uint8]int{9: 64}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() = nil, want error (dscp_by_qci value 64 is out of range 0-63)")
	}
}

func TestLoad_DSCPByQCIValidConfigPasses(t *testing.T) {
	cfg := validConfig()
	cfg.APNs[0].DSCPByQCI = map[uint8]int{9: 0, 5: 46}
	path := writeConfig(t, cfg)
	loaded, err := smfconfig.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	dscpByQCI := loaded.APNs[0].DSCPByQCI
	if dscpByQCI[5] != 46 {
		t.Errorf("DSCPByQCI[5] = %d, want 46 (round-tripped through YAML with a uint8 map key)", dscpByQCI[5])
	}
	if d, ok := dscpByQCI[9]; !ok || d != 0 {
		t.Errorf("DSCPByQCI[9] = %d,%v, want 0,true (DSCP 0 must round-trip distinct from absent)", d, ok)
	}
}

// TestLoad_LocalPolicyValidConfigPasses proves the local_policy
// restructure's target shape round-trips: a named policy referenced by an
// APN's fallback_local_policy, requiring gx.enabled (see validate()).
func TestLoad_LocalPolicyValidConfigPasses(t *testing.T) {
	cfg := validConfig()
	cfg.Gx = smfconfig.GxConfig{Enabled: true, DestinationRealm: "test", RequestTimeoutSeconds: 5}
	cfg.Diameter = smfconfig.DiameterConfig{
		OriginHost: "smf.test", OriginRealm: "test",
		Peers: []smfconfig.DiameterPeerConfig{{Name: "pcrf-1", Address: "pcrf.test:3868"}},
	}
	cfg.LocalPolicy = map[string]smfconfig.LocalPolicyConfig{
		"policy1": {AMBRKbpsUL: 5000, AMBRKbpsDL: 20000},
	}
	cfg.APNs[0].FallbackLocalPolicy = "policy1"
	path := writeConfig(t, cfg)
	loaded, err := smfconfig.Load(path)
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	lp, ok := loaded.LocalPolicy["policy1"]
	if !ok {
		t.Fatal(`loaded.LocalPolicy["policy1"] not found`)
	}
	if lp.AMBRKbpsUL != 5000 || lp.AMBRKbpsDL != 20000 {
		t.Errorf("local_policy.policy1 AMBRKbps = %d/%d, want 5000/20000", lp.AMBRKbpsUL, lp.AMBRKbpsDL)
	}
	if loaded.APNs[0].FallbackLocalPolicy != "policy1" {
		t.Errorf("APNs[0].FallbackLocalPolicy = %q, want %q", loaded.APNs[0].FallbackLocalPolicy, "policy1")
	}
}

// TestLoad_FallbackLocalPolicyUnknownNameRejected proves an operator typo
// (a fallback_local_policy naming a local_policy entry that doesn't
// exist) is a load-time config error, not a silent no-op.
func TestLoad_FallbackLocalPolicyUnknownNameRejected(t *testing.T) {
	cfg := validConfig()
	cfg.Gx = smfconfig.GxConfig{Enabled: true, DestinationRealm: "test", RequestTimeoutSeconds: 5}
	cfg.Diameter = smfconfig.DiameterConfig{
		OriginHost: "smf.test", OriginRealm: "test",
		Peers: []smfconfig.DiameterPeerConfig{{Name: "pcrf-1", Address: "pcrf.test:3868"}},
	}
	cfg.APNs[0].FallbackLocalPolicy = "does-not-exist"
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() = nil, want error (fallback_local_policy names a local_policy entry that does not exist)")
	}
}

// TestLoad_FallbackLocalPolicyRequiresGxEnabled proves
// fallback_local_policy is rejected outright when gx.enabled is false —
// there is no Gx to fail without it, so a silent no-op would hide a
// likely operator mistake (see internal/smf/policy.FallbackPolicy's doc
// comment).
func TestLoad_FallbackLocalPolicyRequiresGxEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.LocalPolicy = map[string]smfconfig.LocalPolicyConfig{"policy1": {AMBRKbpsUL: 5000}}
	cfg.APNs[0].FallbackLocalPolicy = "policy1"
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() = nil, want error (fallback_local_policy set but gx.enabled is false)")
	}
}

// TestLoad_LocalPolicyDedicatedBearerValidated proves a local_policy
// entry's dedicated_bearer content is validated the same way the removed
// per-APN pcc.dedicated_bearer used to be — moved, not dropped.
func TestLoad_LocalPolicyDedicatedBearerValidated(t *testing.T) {
	cfg := validConfig()
	cfg.LocalPolicy = map[string]smfconfig.LocalPolicyConfig{
		"policy1": {DedicatedBearer: smfconfig.DedicatedBearerConfig{QCI: 1, FilterDirection: "sideways"}},
	}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() = nil, want error (local_policy.policy1.dedicated_bearer.filter_direction is invalid)")
	}
}

// Stage C Phase 9c: diameter.origin_host/origin_realm/peers plus
// gx.destination_realm/request_timeout_seconds must all be set whenever
// gx.enabled is true (internal/config/smf's validate() rule, updated when
// peer connectivity moved from GxConfig to the shared DiameterConfig).
func TestLoad_GxEnabledRequiresFields(t *testing.T) {
	baseDiameter := func() smfconfig.DiameterConfig {
		return smfconfig.DiameterConfig{
			OriginHost: "smf.test", OriginRealm: "test",
			Peers: []smfconfig.DiameterPeerConfig{{Name: "pcrf-1", Address: "pcrf:3868"}},
		}
	}
	baseGx := func() smfconfig.GxConfig {
		return smfconfig.GxConfig{
			Enabled: true, DestinationRealm: "test", RequestTimeoutSeconds: 5,
		}
	}
	cases := []struct {
		name   string
		mutate func(*smfconfig.DiameterConfig, *smfconfig.GxConfig)
	}{
		{"missing peers", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.Peers = nil }},
		{"peer missing name", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.Peers[0].Name = "" }},
		{"peer missing address", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.Peers[0].Address = "" }},
		{"peer invalid transport", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.Peers[0].Transport = "udp" }},
		{"missing origin_host", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.OriginHost = "" }},
		{"missing origin_realm", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.OriginRealm = "" }},
		{"bind_addr set (hard scope boundary)", func(d *smfconfig.DiameterConfig, _ *smfconfig.GxConfig) { d.BindAddress = "0.0.0.0:3868" }},
		{"missing destination_realm", func(_ *smfconfig.DiameterConfig, g *smfconfig.GxConfig) { g.DestinationRealm = "" }},
		{"non-positive timeout", func(_ *smfconfig.DiameterConfig, g *smfconfig.GxConfig) { g.RequestTimeoutSeconds = 0 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Diameter = baseDiameter()
			cfg.Gx = baseGx()
			c.mutate(&cfg.Diameter, &cfg.Gx)
			if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
				t.Fatalf("Load() = nil, want error for %s", c.name)
			}
		})
	}
}

// The same missing fields must NOT be rejected when gx.enabled is false —
// they're meaningless if the Gx client never dials.
func TestLoad_GxDisabledFieldsNotRequired(t *testing.T) {
	cfg := validConfig()
	cfg.Diameter = smfconfig.DiameterConfig{}
	cfg.Gx = smfconfig.GxConfig{Enabled: false}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err != nil {
		t.Fatalf("Load() with gx.enabled=false = %v, want nil", err)
	}
}

func TestLoad_GxValidConfigPasses(t *testing.T) {
	cfg := validConfig()
	cfg.Diameter = smfconfig.DiameterConfig{
		OriginHost: "smf.example", OriginRealm: "example",
		Peers: []smfconfig.DiameterPeerConfig{{Name: "pcrf-1", Address: "pcrf.example:3868"}},
	}
	cfg.Diameter.WatchdogIntervalSeconds = 30
	cfg.Gx = smfconfig.GxConfig{
		Enabled: true, DestinationRealm: "example", RequestTimeoutSeconds: 5,
	}
	loaded, err := smfconfig.Load(writeConfig(t, cfg))
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if len(loaded.Diameter.Peers) != 1 || loaded.Diameter.Peers[0].Address != "pcrf.example:3868" || !loaded.Gx.Enabled {
		t.Errorf("Diameter/Gx config did not round-trip: diameter=%+v gx=%+v", loaded.Diameter, loaded.Gx)
	}
}

// TestLoad_GyEnabledRequiresFields (Stage C Phase 10b; updated by the
// unification fix-up, docs/compliance/phase10d-unified-diameter-manager.md)
// mirrors TestLoad_GxEnabledRequiresFields exactly, for Gy's shared
// diameter/gy config section — Gy now validates against the same
// Diameter.Peers Gx uses, not a separate diameter_gy block.
func TestLoad_GyEnabledRequiresFields(t *testing.T) {
	baseDiameter := func() smfconfig.DiameterConfig {
		return smfconfig.DiameterConfig{
			OriginHost: "smf.test", OriginRealm: "test",
			Peers: []smfconfig.DiameterPeerConfig{{Name: "ocs-1", Address: "ocs:3868"}},
		}
	}
	baseGy := func() smfconfig.GyConfig {
		return smfconfig.GyConfig{
			Enabled: true, DestinationRealm: "test", RequestTimeoutSeconds: 5, Fallback: "reject",
		}
	}
	cases := []struct {
		name   string
		mutate func(*smfconfig.DiameterConfig, *smfconfig.GyConfig)
	}{
		{"missing peers", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.Peers = nil }},
		{"peer missing name", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.Peers[0].Name = "" }},
		{"peer missing address", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.Peers[0].Address = "" }},
		{"peer invalid transport", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.Peers[0].Transport = "udp" }},
		{"missing origin_host", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.OriginHost = "" }},
		{"missing origin_realm", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.OriginRealm = "" }},
		{"bind_addr set (hard scope boundary)", func(d *smfconfig.DiameterConfig, _ *smfconfig.GyConfig) { d.BindAddress = "0.0.0.0:3868" }},
		{"missing destination_realm", func(_ *smfconfig.DiameterConfig, g *smfconfig.GyConfig) { g.DestinationRealm = "" }},
		{"non-positive timeout", func(_ *smfconfig.DiameterConfig, g *smfconfig.GyConfig) { g.RequestTimeoutSeconds = 0 }},
		{"invalid fallback", func(_ *smfconfig.DiameterConfig, g *smfconfig.GyConfig) { g.Fallback = "bogus" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Diameter = baseDiameter()
			cfg.Gy = baseGy()
			c.mutate(&cfg.Diameter, &cfg.Gy)
			if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
				t.Fatalf("Load() = nil, want error for %s", c.name)
			}
		})
	}
}

// The same missing fields must NOT be rejected when gy.enabled is false
// (and gx.enabled is also false — shared Diameter.* is only required when
// at least one application needs it).
func TestLoad_GyDisabledFieldsNotRequired(t *testing.T) {
	cfg := validConfig()
	cfg.Diameter = smfconfig.DiameterConfig{}
	cfg.Gy = smfconfig.GyConfig{Enabled: false}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err != nil {
		t.Fatalf("Load() with gy.enabled=false = %v, want nil", err)
	}
}

func TestLoad_GyValidConfigPasses(t *testing.T) {
	cfg := validConfig()
	cfg.Diameter = smfconfig.DiameterConfig{
		OriginHost: "smf.example", OriginRealm: "example",
		Peers: []smfconfig.DiameterPeerConfig{{Name: "ocs-1", Address: "ocs.example:3868"}},
	}
	cfg.Gy = smfconfig.GyConfig{
		Enabled: true, DestinationRealm: "example", RequestTimeoutSeconds: 5, Fallback: "static",
	}
	loaded, err := smfconfig.Load(writeConfig(t, cfg))
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if len(loaded.Diameter.Peers) != 1 || loaded.Diameter.Peers[0].Address != "ocs.example:3868" || loaded.Gy.Fallback != "static" {
		t.Errorf("Diameter/Gy config did not round-trip: diameter=%+v gy=%+v", loaded.Diameter, loaded.Gy)
	}
}

// TestLoad_GxAndGySharePeerList (replaces the old
// TestLoad_GxAndGyIndependentPeers, which asserted the pre-fix-up
// separate-Manager design) proves Gx and Gy correctly share one
// diameter.peers list — the unification fix-up's whole point
// (docs/compliance/phase10d-unified-diameter-manager.md): one shared
// config satisfies both applications' validation requirements without
// duplication, and each is independently enable-able against it.
func TestLoad_GxAndGySharePeerList(t *testing.T) {
	cfg := validConfig()
	cfg.Diameter = smfconfig.DiameterConfig{
		OriginHost: "smf.example", OriginRealm: "example",
		Peers: []smfconfig.DiameterPeerConfig{
			{Name: "pcrf-1", Address: "pcrf.example:3868"},
			{Name: "ocs-1", Address: "ocs.example:3868"},
		},
	}
	cfg.Gx = smfconfig.GxConfig{Enabled: true, DestinationRealm: "example", RequestTimeoutSeconds: 5}
	cfg.Gy = smfconfig.GyConfig{Enabled: true, DestinationRealm: "example", RequestTimeoutSeconds: 5, Fallback: "reject"}
	loaded, err := smfconfig.Load(writeConfig(t, cfg))
	if err != nil {
		t.Fatalf("Load() with Gx and Gy both enabled against one shared peer list = %v, want nil", err)
	}
	if len(loaded.Diameter.Peers) != 2 {
		t.Errorf("Diameter.Peers = %+v, want both configured peers present", loaded.Diameter.Peers)
	}
	if !loaded.Gx.Enabled || !loaded.Gy.Enabled {
		t.Errorf("Gx.Enabled=%v Gy.Enabled=%v, want both true", loaded.Gx.Enabled, loaded.Gy.Enabled)
	}
}

// TestLoad_GyEnabledAloneRequiresSharedDiameter proves gy.enabled alone
// (gx.enabled false) is enough to require diameter.* — the shared block
// is gated on either application, not just Gx.
func TestLoad_GyEnabledAloneRequiresSharedDiameter(t *testing.T) {
	cfg := validConfig()
	cfg.Diameter = smfconfig.DiameterConfig{}
	cfg.Gy = smfconfig.GyConfig{Enabled: true, DestinationRealm: "example", RequestTimeoutSeconds: 5, Fallback: "reject"}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() with gy.enabled=true and empty diameter.peers = nil, want error")
	}
}

// TestLoad_RadiusEnabledRequiresFields mirrors TestLoad_GyEnabledRequiresFields
// for RadiusConfig (Stage C Phase 10c).
func TestLoad_RadiusEnabledRequiresFields(t *testing.T) {
	base := func() smfconfig.RadiusConfig {
		return smfconfig.RadiusConfig{Enabled: true, ServerAddr: "radius.example:1813", Secret: "s3cr3t", TimeoutSeconds: 5}
	}
	cases := []struct {
		name   string
		mutate func(*smfconfig.RadiusConfig)
	}{
		{"missing server_addr", func(r *smfconfig.RadiusConfig) { r.ServerAddr = "" }},
		{"missing secret", func(r *smfconfig.RadiusConfig) { r.Secret = "" }},
		{"non-positive timeout", func(r *smfconfig.RadiusConfig) { r.TimeoutSeconds = 0 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Radius = base()
			c.mutate(&cfg.Radius)
			if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
				t.Fatalf("Load() = nil, want error for %s", c.name)
			}
		})
	}
}

// The same missing fields must NOT be rejected when radius.enabled is false.
func TestLoad_RadiusDisabledFieldsNotRequired(t *testing.T) {
	cfg := validConfig()
	cfg.Radius = smfconfig.RadiusConfig{Enabled: false}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err != nil {
		t.Fatalf("Load() with radius.enabled=false = %v, want nil", err)
	}
}

func TestLoad_RadiusValidConfigPasses(t *testing.T) {
	cfg := validConfig()
	cfg.Radius = smfconfig.RadiusConfig{Enabled: true, ServerAddr: "radius.example:1813", Secret: "s3cr3t", TimeoutSeconds: 5}
	loaded, err := smfconfig.Load(writeConfig(t, cfg))
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if loaded.Radius.ServerAddr != "radius.example:1813" || loaded.Radius.Secret != "s3cr3t" {
		t.Errorf("Radius config did not round-trip: %+v", loaded.Radius)
	}
}

// TestLoad_APNRadiusEnabledRequiresGlobalRadiusEnabled proves an APN cannot
// turn on RADIUS accounting (charging.radius_enabled) while the top-level
// radius.enabled switch is off — there would be no client to send through.
func TestLoad_APNRadiusEnabledRequiresGlobalRadiusEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.APNs = []smfconfig.APNConfig{{
		Name: "internet", IPv4Pool: "10.45.0.0/16",
		Charging: smfconfig.ChargingConfig{RadiusEnabled: true},
	}}
	cfg.Radius = smfconfig.RadiusConfig{Enabled: false}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatalf("Load() = nil, want error: apn charging.radius_enabled=true but radius.enabled=false")
	}
}

// TestLoad_APNRadiusEnabledIndependentOfChargingEnabled proves an APN can
// turn on RADIUS accounting without also enabling PFCP URR/Gy quota
// tracking (ChargingConfig.Enabled) — see ChargingConfig.RadiusEnabled's
// doc comment on why the two are independent.
func TestLoad_APNRadiusEnabledIndependentOfChargingEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.APNs = []smfconfig.APNConfig{{
		Name: "internet", IPv4Pool: "10.45.0.0/16",
		Charging: smfconfig.ChargingConfig{Enabled: false, RadiusEnabled: true},
	}}
	cfg.Radius = smfconfig.RadiusConfig{Enabled: true, ServerAddr: "radius.example:1813", Secret: "s3cr3t", TimeoutSeconds: 5}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err != nil {
		t.Fatalf("Load() = %v, want nil (RadiusEnabled without ChargingConfig.Enabled must be valid)", err)
	}
}

// TestLoad_APNS6bIMSAuthRequiresGlobalS6bEnabled mirrors
// TestLoad_APNRadiusEnabledRequiresGlobalRadiusEnabled for
// APNConfig.S6bIMSAuth (Stage D Phase 11 addendum) — an APN cannot
// require S6b authorization from a client that was never configured.
func TestLoad_APNS6bIMSAuthRequiresGlobalS6bEnabled(t *testing.T) {
	cfg := validConfig()
	cfg.APNs = []smfconfig.APNConfig{{
		Name: "internet", IPv4Pool: "10.45.0.0/16",
		S6bIMSAuth: true,
	}}
	cfg.S6b = smfconfig.S6bConfig{Enabled: false}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatalf("Load() = nil, want error: apn s6b_imsauth=true but s6b.enabled=false")
	}
}

// TestLoad_APNS6bIMSAuthValidConfigPasses proves S6bIMSAuth is accepted
// once s6b.enabled is also true.
func TestLoad_APNS6bIMSAuthValidConfigPasses(t *testing.T) {
	cfg := validConfig()
	cfg.APNs = []smfconfig.APNConfig{{
		Name: "internet", IPv4Pool: "10.45.0.0/16",
		S6bIMSAuth: true,
	}}
	cfg.Diameter = smfconfig.DiameterConfig{
		OriginHost: "smf.example", OriginRealm: "example",
		Peers:                   []smfconfig.DiameterPeerConfig{{Name: "aaa-1", Address: "aaa.example:3868"}},
		WatchdogIntervalSeconds: 30,
	}
	cfg.S6b = smfconfig.S6bConfig{Enabled: true, DestinationRealm: "aaa.example", RequestTimeoutSeconds: 5}
	if _, err := smfconfig.Load(writeConfig(t, cfg)); err != nil {
		t.Fatalf("Load() = %v, want nil (S6bIMSAuth with s6b.enabled=true must be valid)", err)
	}
}
