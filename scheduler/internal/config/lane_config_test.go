package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The background lane's limits: the defaults when the file names none, and the bounds.
func TestBackgroundLimitsDefaultsAndBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:8377\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Limits.BackgroundTools, " "); got != "model_fetch model_store" || c.Limits.BackgroundSlots != 1 {
		t.Errorf("defaults: tools %q, slots %d", got, c.Limits.BackgroundSlots)
	}
	if p := c.Policy(); len(p.BackgroundTools) != 2 || p.BackgroundSlots != 1 {
		t.Errorf("policy: %v %d", p.BackgroundTools, p.BackgroundSlots)
	}

	valid := func(slots int) *Config {
		cfg := &Config{Listen: []string{"127.0.0.1:8377"}, ResultsRoot: "/var/tmp/results", Tools: map[string]Tool{"fake": {Argv: []string{"python3"}}}}
		cfg.Server.BaseURL = "http://127.0.0.1:8080"
		cfg.Baseline.UnitSHA256 = strings.Repeat("a", 64)
		cfg.Ntfy.Topic = "topic"
		cfg.Runner.StepLaunch = "auto"
		cfg.Machine.Kind = "local"
		cfg.Limits.BackgroundSlots = slots
		cfg.GPUClocks.VerifySeconds = 10
		cfg.Limits.BackgroundTools = []string{"model_fetch"}
		return cfg
	}
	if err := valid(3).Validate(path); err != nil {
		t.Errorf("3 slots: %v", err)
	}
	for _, slots := range []int{-1, 9} {
		if err := valid(slots).Validate(path); err == nil || !strings.Contains(err.Error(), "background_slots") {
			t.Errorf("%d slots: %v", slots, err)
		}
	}
}
