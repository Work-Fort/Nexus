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
		cfg := &Config{Listen: []string{"127.0.0.1:8377"}, ResultsRoot: "/var/tmp/results", Tools: map[string]Tool{"fake": {Argv: []string{"python3"}}}}
		cfg.Server.BaseURL = "http://127.0.0.1:8080"
		cfg.Baseline.UnitSHA256 = strings.Repeat("a", 64)
		cfg.Ntfy.Topic = "topic"
		cfg.Runner.StepLaunch = "auto"
		cfg.Machine.Kind = "local"
		cfg.Limits.BackgroundSlots = 1
		cfg.GPUClocks.VerifySeconds = 10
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

// tools.NAME.stall_minutes: absent (nil) falls back to limits.stall_minutes, 0 turns the check
// off for the tool, 1 to 1440 is the tool's own threshold; anything else is refused.
func TestToolStallMinutesKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	doc := "tools:\n  fake:\n    argv: [python3]\n  off:\n    argv: [python3]\n    stall_minutes: 0\n  long:\n    argv: [python3]\n    stall_minutes: 1440\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Tools["fake"].StallMinutes != nil {
		t.Errorf("absent: %v, want nil", *c.Tools["fake"].StallMinutes)
	}
	if got := c.Policy().Tools["fake"].StallMinutes; got != nil {
		t.Errorf("absent in the policy: %v", *got)
	}
	if got := c.Policy().Tools["off"].StallMinutes; got == nil || *got != 0 {
		t.Errorf("0 in the policy: %v", got)
	}
	if got := c.Policy().Tools["long"].StallMinutes; got == nil || *got != 1440 {
		t.Errorf("1440 in the policy: %v", got)
	}

	valid := func(v *float64) *Config {
		cfg := &Config{Listen: []string{"127.0.0.1:8377"}, ResultsRoot: "/var/tmp/results", Tools: map[string]Tool{"fake": {Argv: []string{"python3"}, StallMinutes: v}}}
		cfg.Server.BaseURL = "http://127.0.0.1:8080"
		cfg.Baseline.UnitSHA256 = strings.Repeat("a", 64)
		cfg.Ntfy.Topic = "topic"
		cfg.Runner.StepLaunch = "auto"
		cfg.Machine.Kind = "local"
		cfg.Limits.BackgroundSlots = 1
		cfg.GPUClocks.VerifySeconds = 10
		cfg.Limits.StallMinutes = 15
		return cfg
	}
	num := func(v float64) *float64 { return &v }
	for _, ok := range []*float64{nil, num(0), num(1), num(60), num(1440)} {
		if err := valid(ok).Validate(path); err != nil {
			t.Errorf("tools.fake.stall_minutes %v: %v", ok, err)
		}
	}
	for _, bad := range []float64{-1, 0.5, 1441} {
		if err := valid(num(bad)).Validate(path); err == nil || !strings.Contains(err.Error(), "tools.fake.stall_minutes") {
			t.Errorf("tools.fake.stall_minutes %v: %v", bad, err)
		}
	}
}
