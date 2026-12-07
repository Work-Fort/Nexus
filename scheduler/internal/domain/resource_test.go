package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func goodResource() *domain.ResourceSettings {
	return &domain.ResourceSettings{Name: "harness", Wake: []string{"/usr/bin/example-ctl", "start", "example-host"},
		Ready: []string{"/usr/bin/ssh", "example-host", "true"}, ReadyTimeout: 15 * time.Minute, Poll: 30 * time.Second,
		CommandTimeout: time.Minute, WakeTimeout: time.Minute, KeepaliveEvery: 10 * time.Minute}
}

func TestResourceSettingsValidate(t *testing.T) {
	if err := goodResource().Validate(); err != nil {
		t.Fatalf("good settings: %v", err)
	}
	noWake := goodResource()
	noWake.Wake = nil
	if err := noWake.Validate(); err != nil || noWake.HasWake() {
		t.Errorf("a resource without a wake command: %v", err)
	}
	withKeepalive := goodResource()
	withKeepalive.Keepalive, withKeepalive.YieldExits = []string{"/usr/bin/ssh", "example-host", "touch", "/srv/example/.keep"}, []int{69}
	if err := withKeepalive.Validate(); err != nil {
		t.Errorf("with keepalive: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(r *domain.ResourceSettings)
		want string
	}{
		"name upper":        {func(r *domain.ResourceSettings) { r.Name = "Harness" }, "the name"},
		"name digit first":  {func(r *domain.ResourceSettings) { r.Name = "1h" }, "the name"},
		"name too long":     {func(r *domain.ResourceSettings) { r.Name = "a" + strings.Repeat("b", 32) }, "the name"},
		"wake timeout low":  {func(r *domain.ResourceSettings) { r.WakeTimeout = 0 }, "wake_timeout_s"},
		"wake timeout high": {func(r *domain.ResourceSettings) { r.WakeTimeout = 3601 * time.Second }, "wake_timeout_s"},
		"wake relative":     {func(r *domain.ResourceSettings) { r.Wake = []string{"ctl"} }, "absolute"},
		"ready empty entry": {func(r *domain.ResourceSettings) { r.Ready = []string{"/bin/true", ""} }, "empty"},
		"keepalive":         {func(r *domain.ResourceSettings) { r.Keepalive = []string{"touch"} }, "keepalive"},
		"timeout low":       {func(r *domain.ResourceSettings) { r.ReadyTimeout = 30 * time.Second }, "ready_timeout_min"},
		"timeout high":      {func(r *domain.ResourceSettings) { r.ReadyTimeout = 121 * time.Minute }, "ready_timeout_min"},
		"poll low":          {func(r *domain.ResourceSettings) { r.Poll = 4 * time.Second }, "poll_seconds"},
		"poll high":         {func(r *domain.ResourceSettings) { r.Poll = 601 * time.Second }, "poll_seconds"},
		"command low":       {func(r *domain.ResourceSettings) { r.CommandTimeout = 0 }, "command_timeout_s"},
		"keepalive low":     {func(r *domain.ResourceSettings) { r.KeepaliveEvery = 0 }, "keepalive_minutes"},
		"keepalive high":    {func(r *domain.ResourceSettings) { r.KeepaliveEvery = 121 * time.Minute }, "keepalive_minutes"},
		"yield zero":        {func(r *domain.ResourceSettings) { r.YieldExits = []int{0} }, "yield_exits"},
		"yield nine":        {func(r *domain.ResourceSettings) { r.YieldExits = []int{1, 2, 3, 4, 5, 6, 7, 8, 9} }, "yield_exits"},
	} {
		r := goodResource()
		tc.edit(r)
		if err := r.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want it to mention %q", name, err, tc.want)
		}
	}
	for _, ok := range []string{"a", "harness", "ex-1_b", "a" + strings.Repeat("b", 31)} {
		if !domain.ValidResourceName(ok) {
			t.Errorf("%q should be a name", ok)
		}
	}
}

// The resources a job's steps need, and the yield exits of tool and resource together.
func TestPolicyResources(t *testing.T) {
	p := testkit.Policy(8080)
	p.Resources = map[string]*domain.ResourceSettings{"harness": goodResource(), "gpu-host": goodResource()}
	p.Resources["harness"].YieldExits = []int{69}
	p.Resources["gpu-host"].Name = "gpu-host"
	a, b := testkit.FakeTool(true), testkit.FakeTool(true)
	a.Requires, b.Requires = []string{"harness"}, []string{"gpu-host", "harness", "undefined"}
	p.Tools["a"], p.Tools["b"] = a, b
	if got := strings.Join(p.StepResources("b"), ","); got != "gpu-host,harness" {
		t.Errorf("step resources: %s", got)
	}
	if got := p.StepResources("fake"); len(got) != 0 {
		t.Errorf("a tool that requires nothing: %v", got)
	}
	spec := &domain.JobSpec{Steps: []domain.Step{{Tool: "fake"}, {Tool: "a"}, {Tool: "b"}}}
	if got := strings.Join(p.JobResources(spec, nil), ","); got != "gpu-host,harness" {
		t.Errorf("job resources: %s", got)
	}
	if got := strings.Join(p.JobResources(spec, func(i int) bool { return i >= 1 }), ","); got != "" {
		t.Errorf("only finished steps left: %s", got)
	}
	if got := strings.Join(p.JobResources(spec, func(i int) bool { return i == 2 }), ","); got != "harness" {
		t.Errorf("the last step finished: %s", got)
	}
	if p.YieldResource("a", 69) != "harness" || p.YieldResource("a", 3) != "" || !p.YieldsOn("a", 69) || p.YieldsOn("a", 3) {
		t.Error("the resource's yield exits do not reach its tool")
	}
	if p.YieldResource("fake", 69) != "" {
		t.Error("a tool that does not require the resource yields on its exit")
	}
	if got := p.ResourceNames(); strings.Join(got, ",") != "gpu-host,harness" {
		t.Errorf("names: %v", got)
	}
	f := domain.DescribeFormat(p)
	if len(f.Resources) != 2 || f.Resources[1].Name != "harness" || strings.Join(f.Resources[1].Tools, ",") != "a,b" || f.Resources[1].ReadyTimeoutMin != 15 {
		t.Errorf("format: %+v", f.Resources)
	}
}
