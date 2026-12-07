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
	c.Listen = []string{"127.0.0.1:8377"}
	c.ResultsRoot = "/var/tmp/results"
	c.Tools = map[string]Tool{"fake": {Argv: []string{"python3"}}}
	c.Server.BaseURL = "http://127.0.0.1:8080"
	c.Baseline.UnitSHA256 = strings.Repeat("a", 64)
	c.Ntfy.Topic = "topic"
	c.Runner.StepLaunch = "auto"
	c.Machine.Kind = "local"
	c.Limits.BackgroundSlots = 1
	c.GPUClocks.VerifySeconds = 10
	return c
}

// gpu_clocks: driver none by default, the amdgpu helper in its usual place, two seconds of settling.
func TestGPUClocksDefaults(t *testing.T) {
	c := loadGPU(t, "")
	g := c.GPUClocks
	if g.Driver != "none" || g.Amdgpu.Helper != "/usr/local/libexec/nexus-amdgpu-clocks" || g.Amdgpu.Device != "" || g.SettleSeconds != 2 || g.Amdgpu.Sudo != "sudo" {
		t.Errorf("defaults: %+v", g)
	}
	if c.Policy().GPUClocks {
		t.Error("the policy says the feature is on by default")
	}
	// a settle time of 0 is a setting, not a missing one
	if c := loadGPU(t, "gpu_clocks:\n  settle_seconds: 0\n"); c.GPUClocks.SettleSeconds != 0 {
		t.Errorf("settle 0 became %d", c.GPUClocks.SettleSeconds)
	}
	on := loadGPU(t, "gpu_clocks:\n  driver: amdgpu\n  amdgpu:\n    device: \"0000:03:00.0\"\n    helper: /opt/nexus/amdgpu-clocks\n")
	if !on.Policy().GPUClocks || on.GPUClocks.Amdgpu.Device != "0000:03:00.0" || on.GPUClocks.Amdgpu.Helper != "/opt/nexus/amdgpu-clocks" || on.GPUClocks.Amdgpu.Sudo != "sudo" {
		t.Errorf("amdgpu: %+v", on.GPUClocks)
	}
}

// gpu_clocks.verify_seconds: how long the read-back polls; 10 unless set.
func TestGPUClocksVerifySecondsDefault(t *testing.T) {
	if c := loadGPU(t, ""); c.GPUClocks.VerifySeconds != 10 {
		t.Errorf("default %d, want 10", c.GPUClocks.VerifySeconds)
	}
	if c := loadGPU(t, "gpu_clocks:\n  verify_seconds: 30\n"); c.GPUClocks.VerifySeconds != 30 {
		t.Errorf("set 30 became %d", c.GPUClocks.VerifySeconds)
	}
	// 0 is set, not missing, and is refused
	c := validGPU(loadGPU(t, ""))
	c.GPUClocks.VerifySeconds = 0
	if err := c.Validate("x"); err == nil || !strings.Contains(err.Error(), "gpu_clocks.verify_seconds") {
		t.Errorf("verify 0: %v", err)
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
	for _, n := range []int{1, 10, 120} {
		c := validGPU(loadGPU(t, ""))
		c.GPUClocks.VerifySeconds = n
		if err := c.Validate("x"); err != nil {
			t.Errorf("verify %d: %v", n, err)
		}
	}
	for _, n := range []int{-1, 0, 121} {
		c := validGPU(loadGPU(t, ""))
		c.GPUClocks.VerifySeconds = n
		if err := c.Validate("x"); err == nil || !strings.Contains(err.Error(), "gpu_clocks.verify_seconds") {
			t.Errorf("verify %d: %v", n, err)
		}
	}
	cases := []struct {
		name  string
		set   func(*Config)
		field string
	}{
		{"device", func(c *Config) { c.GPUClocks.Amdgpu.Device = "0000:03:00" }, "gpu_clocks.amdgpu.device"},
		{"helper", func(c *Config) { c.GPUClocks.Amdgpu.Helper = "relative/helper" }, "gpu_clocks.amdgpu.helper"},
		{"sudo", func(c *Config) { c.GPUClocks.Amdgpu.Sudo = "sudo -n" }, "gpu_clocks.amdgpu.sudo"},
		{"driver", func(c *Config) { c.GPUClocks.Driver = "nvidia" }, "gpu_clocks.driver"},
		{"fake needs a fake machine", func(c *Config) { c.GPUClocks.Driver = "fake" }, "needs machine.kind fake"},
		{"amdgpu needs a command channel", func(c *Config) { c.GPUClocks.Driver = "amdgpu"; c.Machine.Kind = "fake" }, "machine.kind fake has none"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := validGPU(loadGPU(t, ""))
			c.set(cfg)
			if err := cfg.Validate("x"); err == nil || !strings.Contains(err.Error(), c.field) {
				t.Errorf("err = %v, want %q", err, c.field)
			}
		})
	}
	if err := validGPU(loadGPU(t, "")).Validate("x"); err != nil {
		t.Errorf("defaults do not validate: %v", err)
	}
}
