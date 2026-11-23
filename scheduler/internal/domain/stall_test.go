package domain_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
	"nexus/internal/testkit"
)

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
	spec, err := domain.ParseJob(stallJob("30"), testkit.Policy(8080))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Steps[0].StallFailMin != 30 {
		t.Errorf("kept: %v", spec.Steps[0].StallFailMin)
	}
	if spec, err := domain.ParseJob(stallJob(""), testkit.Policy(8080)); err != nil || spec.Steps[0].StallFailMin != 0 {
		t.Errorf("absent: %v %v", spec, err)
	}
	for _, bad := range []string{"0", "1441", "1.5", "-3", `"5"`, "null"} {
		_, err := domain.ParseJob(stallJob(bad), testkit.Policy(8080))
		if err == nil || !strings.Contains(err.Error(), "stall_fail_min") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := domain.ParseJob(stallJob("1440"), testkit.Policy(8080)); err != nil {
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
