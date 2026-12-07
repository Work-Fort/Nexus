package config

import (
	"strings"
	"testing"
	"time"
)

const resourceDoc = `
resources:
  harness:
    wake: ["/usr/bin/example-ctl", "start", "example-host"]
    ready: ["/usr/bin/ssh", "-o", "ConnectTimeout=10", "example-host", "true"]
    ready_timeout_min: 15
    keepalive: ["/usr/bin/ssh", "example-host", "touch", "/srv/example/.keep-awake"]
    yield_exits: [69]
tools:
  some_tool:
    argv: [python3]
    requires: [harness]
`

// resources: the defaults, the conversion to the policy, and the tool's requires.
func TestResourcesLoadAndPolicy(t *testing.T) {
	c := load(t, resourceDoc)
	r := c.Resources["harness"]
	if r.PollSeconds != 30 || r.CommandTimeoutS != 60 || r.KeepaliveMinutes != 10 || r.ReadyTimeoutMin != 15 {
		t.Errorf("defaults: %+v", r)
	}
	p := c.Policy()
	set := p.Resources["harness"]
	if set == nil || set.Name != "harness" || set.ReadyTimeout != 15*time.Minute || set.Poll != 30*time.Second || set.CommandTimeout != time.Minute ||
		set.KeepaliveEvery != 10*time.Minute || len(set.YieldExits) != 1 || set.Wake[1] != "start" {
		t.Errorf("settings: %+v", set)
	}
	if got := p.Tools["some_tool"].Requires; len(got) != 1 || got[0] != "harness" {
		t.Errorf("requires: %v", got)
	}
	if !p.YieldsOn("some_tool", 69) || p.YieldResource("some_tool", 69) != "harness" || p.YieldsOn("some_tool", 3) {
		t.Error("yield exits of the resource do not reach the tool")
	}
	if err := validCfg(c).Validate("config.yaml"); err != nil {
		t.Errorf("a valid configuration: %v", err)
	}
	if got := len(p.StepResources("some_tool")); got != 1 {
		t.Errorf("step resources: %d", got)
	}
}

// validCfg completes a loaded configuration with the keys Validate requires.
func validCfg(c *Config) *Config {
	c.Listen = []string{"127.0.0.1:8377"}
	c.ResultsRoot = "/var/tmp/results"
	c.Server.BaseURL = "http://127.0.0.1:8080"
	c.Baseline.UnitSHA256 = strings.Repeat("a", 64)
	c.Ntfy.Topic = "topic"
	c.Runner.StepLaunch = "auto"
	c.Machine.Kind = "local"
	return c
}

// Every problem is named by its key.
func TestResourcesValidation(t *testing.T) {
	cases := map[string]struct{ edit, want string }{
		"unknown requires":  {"requires: [harness]", "tools.some_tool.requires"},
		"requires twice":    {"requires: [harness, harness]", "listed twice"},
		"wake timeout zero": {"wake_timeout_s: 0", "wake_timeout_s"},
		"wake timeout big":  {"wake_timeout_s: 3601", "wake_timeout_s"},
		"wake relative":     {`wake: ["example-ctl", "start"]`, "resources.harness.wake: the first entry must be an absolute path"},
		"wake empty entry":  {`wake: ["/usr/bin/example-ctl", ""]`, "no entry may be empty"},
		"ready relative":    {`ready: ["ssh", "example-host"]`, "resources.harness.ready"},
		"keepalive bad":     {`keepalive: ["touch", "x"]`, "resources.harness.keepalive"},
		"timeout zero":      {"ready_timeout_min: 0", "ready_timeout_min"},
		"timeout big":       {"ready_timeout_min: 121", "ready_timeout_min"},
		"poll small":        {"poll_seconds: 4", "poll_seconds"},
		"poll big":          {"poll_seconds: 601", "poll_seconds"},
		"poll zero":         {"poll_seconds: 0", "poll_seconds"},
		"command timeout":   {"command_timeout_s: 0", "command_timeout_s"},
		"keepalive minutes": {"keepalive_minutes: 121", "keepalive_minutes"},
		"yield zero":        {"yield_exits: [0]", "resources.harness.yield_exits"},
		"yield twice":       {"yield_exits: [69, 69]", "listed twice"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			lines := map[string]string{
				"wake":              `["/usr/bin/example-ctl", "start", "example-host"]`,
				"ready":             `["/usr/bin/ssh", "example-host", "true"]`,
				"ready_timeout_min": "15",
			}
			doc, requires, resource := "", "", "harness"
			switch key, val, _ := strings.Cut(tc.edit, ": "); key {
			case "requires":
				requires = "    requires: " + val + "\n"
				if name == "unknown requires" {
					resource = "other"
				}
			default:
				lines[key] = val
			}
			doc = "resources:\n  " + resource + ":\n"
			for _, k := range []string{"wake", "ready", "ready_timeout_min", "keepalive", "poll_seconds", "command_timeout_s", "wake_timeout_s", "keepalive_minutes", "yield_exits"} {
				if v, ok := lines[k]; ok {
					doc += "    " + k + ": " + v + "\n"
				}
			}
			doc += "tools:\n  some_tool:\n    argv: [python3]\n" + requires
			err := validCfg(load(t, doc)).Validate("config.yaml")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want it to say %q", err, tc.want)
			}
		})
	}
}

func TestResourceNameAndRequiredKeys(t *testing.T) {
	bad := `
resources:
  Bad_Name:
    wake: ["/usr/bin/example-ctl"]
    ready: ["/usr/bin/example-ctl"]
    ready_timeout_min: 5
tools:
  t: {argv: [python3]}
`
	if err := validCfg(load(t, bad)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "resources.Bad_Name") {
		t.Errorf("name: %v", err)
	}
	// ready_timeout_min has no default
	missing := "resources:\n  harness:\n    wake: [\"/usr/bin/example-ctl\"]\n    ready: [\"/usr/bin/example-ctl\"]\ntools:\n  t: {argv: [python3]}\n"
	if err := validCfg(load(t, missing)).Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "ready_timeout_min") {
		t.Errorf("missing timeout: %v", err)
	}
	// no resources: nothing changes
	none := "tools:\n  t: {argv: [python3]}\n"
	if err := validCfg(load(t, none)).Validate("config.yaml"); err != nil {
		t.Errorf("no resources: %v", err)
	}
}

// wake is optional, wake_timeout_s has its own range and default, and a wait shorter than the
// wake command only warns.
func TestResourceWithoutWakeAndWakeTimeout(t *testing.T) {
	c := load(t, "resources:\n  harness:\n    ready: [\"/usr/bin/example-ctl\", \"ready\"]\n    ready_timeout_min: 5\ntools:\n  t: {argv: [python3], requires: [harness]}\n")
	if err := validCfg(c).Validate("config.yaml"); err != nil {
		t.Fatalf("a resource with only ready: %v", err)
	}
	set := c.Policy().Resources["harness"]
	if set.HasWake() || set.WakeTimeout != time.Minute {
		t.Errorf("no wake: %+v", set)
	}
	if w := c.ResourceWarnings(); len(w) != 0 {
		t.Errorf("warnings without a wake: %v", w)
	}
	short := load(t, "resources:\n  harness:\n    wake: [\"/usr/bin/example-ctl\", \"wake\"]\n    wake_timeout_s: 900\n    ready: [\"/usr/bin/example-ctl\", \"ready\"]\n    ready_timeout_min: 5\ntools:\n  t: {argv: [python3]}\n")
	if err := validCfg(short).Validate("config.yaml"); err != nil {
		t.Errorf("a short ready_timeout_min is only a warning: %v", err)
	}
	if w := short.ResourceWarnings(); len(w) != 1 || !strings.Contains(w[0], "ready_timeout_min") || !strings.Contains(w[0], "wake_timeout_s") {
		t.Errorf("warnings: %v", w)
	}
	long := load(t, "resources:\n  harness:\n    wake: [\"/usr/bin/example-ctl\", \"wake\"]\n    wake_timeout_s: 900\n    ready: [\"/usr/bin/example-ctl\", \"ready\"]\n    ready_timeout_min: 15\ntools:\n  t: {argv: [python3]}\n")
	if w := long.ResourceWarnings(); len(w) != 0 {
		t.Errorf("warnings: %v", w)
	}
}
