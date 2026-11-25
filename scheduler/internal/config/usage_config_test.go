package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadUsage(t *testing.T, usage string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	doc := "server: {base_url: http://127.0.0.1:8080}\n" + "baseline: {unit_sha256: " + strings.Repeat("a", 64) + ", total_slots: 1, n_ctx: 1}\n" +
		"results_root: /var/tmp/results\n" +
		"tools:\n  tool_a: {argv: [/bin/true]}\n  tool_b: {argv: [/bin/true]}\n" + usage
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		return nil, err
	}
	return c, c.Validate(path)
}

func TestUsageDefaults(t *testing.T) {
	c, err := loadUsage(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Usage.Timezone != "UTC" || c.Usage.IdleAlertMinutes != 60 || c.Usage.HeartbeatSeconds != 15 || c.Usage.EnergyProbeTimeoutS != 10 || c.Usage.EnergySampleMinutes != 10 || len(c.Usage.EnergyProbe) != 0 {
		t.Errorf("defaults: %+v", c.Usage)
	}
	if len(c.Policy().JobKinds) != 0 {
		t.Errorf("job kinds: %v", c.Policy().JobKinds)
	}
}

func TestUsageKindsAndTheirTools(t *testing.T) {
	c, err := loadUsage(t, "usage:\n  timezone: Europe/Berlin\n  idle_alert_minutes: 0\n  kinds:\n    eval: [tool_a]\n    speed: [tool_b]\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Usage.IdleAlertMinutes != 0 || c.Usage.Timezone != "Europe/Berlin" {
		t.Errorf("%+v", c.Usage)
	}
	m := c.UsageToolKinds()
	if m["tool_a"] != "eval" || m["tool_b"] != "speed" {
		t.Errorf("tool kinds %v", m)
	}
	if got := strings.Join(c.Policy().JobKinds, ","); got != "eval,speed" {
		t.Errorf("job kinds %q", got)
	}
}

func TestUsageRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ usage, want string }{
		"zone":          {"usage: {timezone: Mars/Base}", "usage.timezone"},
		"reserved":      {"usage:\n  kinds:\n    other: [tool_a]\n", "reserved"},
		"verify":        {"usage:\n  kinds:\n    verify: [tool_a]\n", "reserved"},
		"bad name":      {"usage:\n  kinds:\n    Eval: [tool_a]\n", "lower case"},
		"unknown tool":  {"usage:\n  kinds:\n    eval: [nope]\n", "not a tool"},
		"twice":         {"usage:\n  kinds:\n    eval: [tool_a]\n    speed: [tool_a]\n", "both"},
		"negative idle": {"usage: {idle_alert_minutes: -1}", "idle_alert_minutes"},
		"heartbeat 0":   {"usage: {heartbeat_seconds: 0}", "heartbeat_seconds"},
		"probe path":    {"usage: {energy_probe: [read-energy]}", "absolute"},
		"probe empty":   {"usage: {energy_probe: [/bin/probe, \"\"]}", "empty"},
		"probe timeout": {"usage: {energy_probe_timeout_s: 0}", "energy_probe_timeout_s"},
		"sample 0":      {"usage: {energy_sample_minutes: 0}", "energy_sample_minutes"},
		"sample 31":     {"usage: {energy_sample_minutes: 31}", "energy_sample_minutes"},
	} {
		if _, err := loadUsage(t, tc.usage); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, tc.want)
		}
	}
}
