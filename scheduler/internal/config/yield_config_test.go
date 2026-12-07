package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func yieldCfg(yields []int, max int) *Config {
	cfg := &Config{Listen: []string{"127.0.0.1:8377"}, ResultsRoot: "/var/tmp/results", Tools: map[string]Tool{"fake": {Argv: []string{"python3"}, YieldExits: yields}}}
	cfg.Server.BaseURL = "http://127.0.0.1:8080"
	cfg.Baseline.UnitSHA256 = strings.Repeat("a", 64)
	cfg.Ntfy.Topic = "topic"
	cfg.Runner.StepLaunch = "auto"
	cfg.Machine.Kind = "local"
	cfg.Limits.BackgroundSlots = 1
	cfg.GPUClocks.VerifySeconds = 10
	cfg.Limits.StallMinutes = 15
	cfg.Limits.MaxToolYields = max
	return cfg
}

func load(t *testing.T, doc string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// tools.NAME.yield_exits: absent means none; 1 to 255, at most 8, no duplicates.
func TestToolYieldExits(t *testing.T) {
	c := load(t, "tools:\n  plain:\n    argv: [python3]\n  swe:\n    argv: [python3]\n    yield_exits: [75, 3]\n")
	if got := c.Policy().Tools["plain"].YieldExits; len(got) != 0 {
		t.Errorf("absent: %v", got)
	}
	if p := c.Policy().Tools["swe"]; len(p.YieldExits) != 2 || !p.YieldsOn(75) || !p.YieldsOn(3) || p.YieldsOn(1) {
		t.Errorf("policy: %v", p.YieldExits)
	}
	for _, ok := range [][]int{nil, {}, {75}, {1, 255}, {1, 2, 3, 4, 5, 6, 7, 8}} {
		if err := yieldCfg(ok, 3).Validate("config.yaml"); err != nil {
			t.Errorf("yield_exits %v: %v", ok, err)
		}
	}
	for name, bad := range map[string][]int{"zero": {0}, "negative": {-1}, "too big": {256}, "duplicate": {75, 75}, "nine": {1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		if err := yieldCfg(bad, 3).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "tools.fake.yield_exits") {
			t.Errorf("%s %v: %v", name, bad, err)
		}
	}
}

// limits.max_tool_yields: 3 by default, 1 to 20.
func TestMaxToolYields(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\n")
	if c.Limits.MaxToolYields != 3 {
		t.Errorf("default: %d", c.Limits.MaxToolYields)
	}
	if c := load(t, "limits:\n  max_tool_yields: 20\n"); c.Limits.MaxToolYields != 20 {
		t.Errorf("read: %d", c.Limits.MaxToolYields)
	}
	for _, ok := range []int{1, 3, 20} {
		if err := yieldCfg(nil, ok).Validate("config.yaml"); err != nil {
			t.Errorf("max_tool_yields %d: %v", ok, err)
		}
	}
	for _, bad := range []int{-1, 21} {
		if err := yieldCfg(nil, bad).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "max_tool_yields") {
			t.Errorf("max_tool_yields %d: %v", bad, err)
		}
	}
	// written as 0 in the file: refused, not silently the default
	zero := load(t, "limits:\n  max_tool_yields: 0\n")
	if err := yieldCfg(nil, zero.Limits.MaxToolYields).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "max_tool_yields") {
		t.Errorf("max_tool_yields 0 in the file: %v", err)
	}
}
