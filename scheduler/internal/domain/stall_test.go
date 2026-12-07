package domain_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// stallPolicy is the test policy with the stall check on at the default 15 minutes.
func stallPolicy() *domain.Policy {
	p := testkit.Policy(8080)
	p.StallMinutes = 15
	return p
}

// stallJob is laneJob with a stall_fail_min on its one step.
func stallJob(value string) []byte {
	doc := map[string]any{"owner": "o", "steps": []any{map[string]any{"tool": "fake", "args": []string{"exp1"}}}}
	if value != "" {
		doc["steps"].([]any)[0].(map[string]any)["stall_fail_min"] = json.RawMessage(value)
	}
	b, _ := json.Marshal(doc)
	return b
}

// stall_fail_min is a whole number of minutes from 1 to 1440, and it is kept on the step.
func TestStallFailMinParsing(t *testing.T) {
	spec, err := domain.ParseJob(stallJob("30"), stallPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if spec.Steps[0].StallFailMin != 30 {
		t.Errorf("kept: %v", spec.Steps[0].StallFailMin)
	}
	if spec, err := domain.ParseJob(stallJob(""), stallPolicy()); err != nil || spec.Steps[0].StallFailMin != 0 {
		t.Errorf("absent: %v %v", spec, err)
	}
	for _, bad := range []string{"0", "1441", "1.5", "-3", `"5"`, "null"} {
		_, err := domain.ParseJob(stallJob(bad), stallPolicy())
		if err == nil || !strings.Contains(err.Error(), "stall_fail_min") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := domain.ParseJob(stallJob("1440"), stallPolicy()); err != nil {
		t.Errorf("1440: %v", err)
	}
}

// The stall outcome is a final one, like a timeout.
func TestStalledIsFinal(t *testing.T) {
	if !(domain.StepResult{Outcome: domain.OutcomeStalled}).Final() {
		t.Error("a stalled step is final")
	}
}

// Progress moves when done or current changes, and the rate keeps counting from done only.
func TestObserveMovedFollowsDoneAndCurrent(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	first := domain.StepProgress{Done: 2, Total: 10}.Observe(nil, t0)
	if !first.Moved.Equal(t0) || !first.At.Equal(t0) {
		t.Fatalf("first reading: %+v", first)
	}
	same := domain.StepProgress{Done: 2, Total: 10}.Observe(&first, t0.Add(time.Minute))
	if !same.Moved.Equal(t0) {
		t.Errorf("no change keeps the time it last moved: %v", same.Moved)
	}
	cur := domain.StepProgress{Done: 2, Total: 10, Current: "s01"}.Observe(&same, t0.Add(2*time.Minute))
	if !cur.Moved.Equal(t0.Add(2*time.Minute)) || !cur.At.Equal(t0) {
		t.Errorf("a new current moves Moved, not the rate's At: moved %v at %v", cur.Moved, cur.At)
	}
	done := domain.StepProgress{Done: 3, Total: 10, Current: "s01"}.Observe(&cur, t0.Add(3*time.Minute))
	if !done.Moved.Equal(t0.Add(3*time.Minute)) || !done.At.Equal(t0.Add(3*time.Minute)) {
		t.Errorf("a finished unit moves both: %+v", done)
	}
}

// A tool's stall_minutes overrides limits.stall_minutes: absent falls back to the global
// value, 0 turns the check off for the tool, and a number is the tool's own threshold.
func TestStallLimitPerTool(t *testing.T) {
	p := stallPolicy()
	minutes := func(v float64) *float64 { return &v }
	tool := p.Tools["fake"]
	tool.StallMinutes = minutes(60)
	p.Tools["fake"] = tool
	tool = p.Tools["fetch"]
	tool.StallMinutes = minutes(0)
	p.Tools["fetch"] = tool
	for name, want := range map[string]float64{"fake": 60, "fetch": 0, "plain": 15, "missing": 15} {
		if got := p.StallLimit(name); got != want {
			t.Errorf("StallLimit(%s) = %v, want %v", name, got, want)
		}
	}
	p.StallMinutes = 0
	if got := p.StallLimit("plain"); got != 0 {
		t.Errorf("global off, tool absent: %v", got)
	}
	if got := p.StallLimit("fake"); got != 60 {
		t.Errorf("global off, tool 60: %v", got)
	}
}

// stall_fail_min needs the stall check on for the step's tool: refused when the tool's
// effective threshold is 0, accepted when the tool sets its own.
func TestStallFailMinNeedsDetectionForTheTool(t *testing.T) {
	off := stallPolicy()
	off.StallMinutes = 0
	if _, err := domain.ParseJob(stallJob("30"), off); err == nil || !strings.Contains(err.Error(), "stall check on") {
		t.Errorf("global off: %v", err)
	}
	tool := off.Tools["fake"]
	tool.StallMinutes = new(float64)
	*tool.StallMinutes = 5
	off.Tools["fake"] = tool
	if _, err := domain.ParseJob(stallJob("30"), off); err != nil {
		t.Errorf("the tool sets 5 minutes: %v", err)
	}
	on := stallPolicy()
	tool = on.Tools["fake"]
	tool.StallMinutes = new(float64)
	on.Tools["fake"] = tool
	if _, err := domain.ParseJob(stallJob("30"), on); err == nil || !strings.Contains(err.Error(), "stall_fail_min") {
		t.Errorf("the tool is off (0) while limits.stall_minutes is 15: %v", err)
	}
	if _, err := domain.ParseJob(stallJob(""), on); err != nil {
		t.Errorf("a step without stall_fail_min is not affected: %v", err)
	}
}
