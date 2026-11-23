package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadGPU(t *testing.T, yaml string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:8377\n"+yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func validGPU(c *Config) *Config {
	c.Listen = "127.0.0.1:8377"
	c.ResultsRoot = "/var/tmp/results"
	c.Tools = map[string]Tool{"fake": {Argv: []string{"python3"}}}
	c.Server.BaseURL = "http://127.0.0.1:8080"
	c.Baseline.UnitSHA256 = strings.Repeat("a", 64)
	c.Ntfy.Topic = "topic"
	c.Runner.StepLaunch = "auto"
	c.Machine.Kind = "local"
	c.Limits.BackgroundSlots = 1
	return c
}

// gpu_clocks: off by default, the helper in its usual place, two seconds of settling.
func TestGPUClocksDefaults(t *testing.T) {
	c := loadGPU(t, "")
	g := c.GPUClocks
	if g.Enabled || g.Helper != "/usr/local/libexec/nexus-gpu-clocks" || g.Device != "" || g.SettleSeconds != 2 || g.Sudo != "sudo" {
		t.Errorf("defaults: %+v", g)
	}
	if c.Policy().GPUClocks {
		t.Error("the policy says the feature is on by default")
	}
	// a settle time of 0 is a setting, not a missing one
	if c := loadGPU(t, "gpu_clocks:\n  settle_seconds: 0\n"); c.GPUClocks.SettleSeconds != 0 {
		t.Errorf("settle 0 became %d", c.GPUClocks.SettleSeconds)
	}
	on := loadGPU(t, "gpu_clocks:\n  enabled: true\n  device: \"0000:03:00.0\"\n  helper: /opt/nexus/gpu-clocks\n")
	if !on.Policy().GPUClocks || on.GPUClocks.Device != "0000:03:00.0" || on.GPUClocks.Helper != "/opt/nexus/gpu-clocks" {
		t.Errorf("enabled: %+v", on.GPUClocks)
	}
}

func TestGPUClocksRanges(t *testing.T) {
	for _, n := range []int{0, 2, 60} {
		c := validGPU(loadGPU(t, ""))
		c.GPUClocks.SettleSeconds = n
		if err := c.Validate("x"); err != nil {
			t.Errorf("settle %d: %v", n, err)
		}
	}
	for _, n := range []int{-1, 61} {
		c := validGPU(loadGPU(t, ""))
		c.GPUClocks.SettleSeconds = n
		if err := c.Validate("x"); err == nil || !strings.Contains(err.Error(), "gpu_clocks.settle_seconds") {
			t.Errorf("settle %d: %v", n, err)
		}
	}
	for field, bad := range map[string]string{"device": "0000:03:00", "helper": "relative/helper", "sudo": "sudo -n"} {
		c := validGPU(loadGPU(t, ""))
		switch field {
		case "device":
			c.GPUClocks.Device = bad
		case "helper":
			c.GPUClocks.Helper = bad
		case "sudo":
			c.GPUClocks.Sudo = bad
		}
		if err := c.Validate("x"); err == nil || !strings.Contains(err.Error(), "gpu_clocks."+field) {
			t.Errorf("%s %q: %v", field, bad, err)
		}
	}
	if err := validGPU(loadGPU(t, "")).Validate("x"); err != nil {
		t.Errorf("defaults do not validate: %v", err)
	}
}
