package upfconfig_test

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	upfconfig "vectorcore-upf/internal/config/upf"
)

// validConfig returns a Default() config with the fields validate()
// requires beyond the zero-value/Default() baseline filled in (node_id,
// pfcp.node_ip), and dataplane.attach_on_start turned off so this phase's
// metrics validation can be exercised without the unrelated
// s5u_ifname/sgi_interfaces requirement tripping validate() first (that
// requirement predates this phase and is out of scope here).
func validConfig() *upfconfig.Config {
	cfg := upfconfig.Default()
	cfg.UPF.NodeID = "upf-1"
	cfg.PFCP.NodeIP = "10.0.0.2"
	cfg.Dataplane.AttachOnStart = false
	return cfg
}

func writeConfig(t *testing.T, cfg *upfconfig.Config) string {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "upf.yaml")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	return path
}

func TestLoad_ValidConfigPasses(t *testing.T) {
	if _, err := upfconfig.Load(writeConfig(t, validConfig())); err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
}

// Stage A Phase 6: metrics.listen must be set (internal/config/upf's new
// MetricsConfig validation).
func TestLoad_MetricsListenRequired(t *testing.T) {
	cfg := validConfig()
	cfg.Metrics.Listen = ""
	if _, err := upfconfig.Load(writeConfig(t, cfg)); err == nil {
		t.Fatal("Load() with empty metrics.listen = nil, want error")
	}
}

// Default-path fallback: Default() must ship a non-empty metrics listen
// address, or every unmodified example/deployment config silently fails
// validate().
func TestDefault_MetricsDefaults(t *testing.T) {
	cfg := upfconfig.Default()
	if cfg.Metrics.Listen == "" {
		t.Error("Default().Metrics.Listen is empty, want a bind address")
	}
}
