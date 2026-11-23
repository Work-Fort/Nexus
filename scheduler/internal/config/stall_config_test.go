package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// limits.stall_minutes: 15 by default, 0 turns the check off, and it is bounded.
func TestStallMinutesDefaultAndBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:8377\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.StallMinutes != 15 || c.Policy().StallMinutes != 15 {
		t.Errorf("default: %v %v", c.Limits.StallMinutes, c.Policy().StallMinutes)
	}

	valid := func(minutes float64) *Config {
		cfg := &Config{Listen: "127.0.0.1:8377", ResultsRoot: "/var/tmp/results", Tools: map[string]Tool{"fake": {Argv: []string{"python3"}}}}
		cfg.Server.BaseURL = "http://127.0.0.1:8080"
		cfg.Baseline.UnitSHA256 = strings.Repeat("a", 64)
		cfg.Ntfy.Topic = "topic"
		cfg.Runner.StepLaunch = "auto"
		cfg.Machine.Kind = "local"
		cfg.Limits.BackgroundSlots = 1
		cfg.Limits.StallMinutes = minutes
		return cfg
	}
	for _, ok := range []float64{0, 15, 1440} {
		if err := valid(ok).Validate(path); err != nil {
			t.Errorf("%v minutes: %v", ok, err)
		}
	}
	for _, bad := range []float64{-1, 1441} {
		if err := valid(bad).Validate(path); err == nil || !strings.Contains(err.Error(), "stall_minutes") {
			t.Errorf("%v minutes: %v", bad, err)
		}
	}
}
