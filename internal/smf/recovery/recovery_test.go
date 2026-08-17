package recovery

import (
	"path/filepath"
	"testing"
)

func TestLoadOrInit_FirstBoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery.counter")
	c, err := LoadOrInit(path)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if c.Value() != 1 {
		t.Fatalf("first-boot Value() = %d, want 1", c.Value())
	}
}

func TestLoadOrInit_PersistsAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery.counter")
	c1, err := LoadOrInit(path)
	if err != nil {
		t.Fatalf("LoadOrInit (1st): %v", err)
	}
	c2, err := LoadOrInit(path)
	if err != nil {
		t.Fatalf("LoadOrInit (2nd): %v", err)
	}
	if c2.Value() != c1.Value()+1 {
		t.Fatalf("2nd restart Value() = %d, want %d", c2.Value(), c1.Value()+1)
	}
}

func TestCounter_WrapsAt255(t *testing.T) {
	c := New(255)
	if c.Value() != 0 {
		t.Fatalf("New(255).Value() = %d, want 0 (wraps per 1-octet encoding)", c.Value())
	}
}
