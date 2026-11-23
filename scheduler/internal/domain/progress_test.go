package domain

import (
	"testing"
	"time"
)

func TestParseProgress(t *testing.T) {
	good := `{"done": 14, "total": 36, "unit": "spans", "updated": 1795000000, "current": "w102-k3wjpm"}`
	p, ok := ParseProgress([]byte(good))
	if !ok || p.Done != 14 || p.Total != 36 || p.Unit != "spans" || p.Current != "w102-k3wjpm" {
		t.Fatalf("a good report: %+v %v", p, ok)
	}
	// what the experiment scripts write: indented, "current" null at first, then a span name
	p, ok = ParseProgress([]byte("{\n \"done\": 0,\n \"total\": 12,\n \"unit\": \"spans\",\n \"updated\": 1795000000,\n \"current\": null\n}"))
	if !ok || p.Total != 12 || p.Current != "" {
		t.Errorf("the scripts' first report: %+v %v", p, ok)
	}
	p, ok = ParseProgress([]byte(`{"done": 3, "total": 12, "unit": "spans", "updated": 1795000000, "current": "exp1-w102-k3wjpm-rep1-B-none@ram16g"}`))
	if !ok || p.Current != "exp1-w102-k3wjpm-rep1-B-none@ram16g" {
		t.Errorf("a span name as current: %+v %v", p, ok)
	}
	// free text is dropped, the numbers stay
	p, ok = ParseProgress([]byte(`{"done": 1, "total": 2, "unit": "some long words here", "current": "a sentence, not an id"}`))
	if !ok || p.Unit != "items" || p.Current != "" || p.Done != 1 {
		t.Errorf("free text must be dropped: %+v %v", p, ok)
	}
	for name, raw := range map[string]string{
		"empty":            ``,
		"not JSON":         `{"done": 1,`,
		"no total":         `{"done": 1}`,
		"no done":          `{"total": 5}`,
		"zero total":       `{"done": 0, "total": 0}`,
		"negative":         `{"done": -1, "total": 5}`,
		"more than total":  `{"done": 6, "total": 5}`,
		"fraction":         `{"done": 1.5, "total": 5}`,
		"huge total":       `{"done": 1, "total": 9007199254740992}`,
		"far too big":      `{"done": 1, "total": 1e300}`,
		"strings":          `{"done": "1", "total": "5"}`,
		"an array instead": `[1, 5]`,
	} {
		if p, ok := ParseProgress([]byte(raw)); ok {
			t.Errorf("%s: accepted as %+v", name, p)
		}
	}
	if _, ok := ParseProgress(make([]byte, MaxProgressBytes+1)); ok {
		t.Error("a file over the size limit was accepted")
	}
}

func TestParseProgressUnitsAndCap(t *testing.T) {
	for in, want := range map[string]string{"": "items", "items": "items", "bytes": "bytes", "MiB": "MiB", "tasks": "tasks", "spans": "spans", "GiB": "GiB", "some long words here": "items", "a-unit-name-over-16-chars": "items", "PRIVATE free text": "items"} {
		raw := `{"done": 1, "total": 2}`
		if in != "" {
			raw = `{"done": 1, "total": 2, "unit": "` + in + `"}`
		}
		if p, ok := ParseProgress([]byte(raw)); !ok || p.Unit != want {
			t.Errorf("unit %q: %+v %v, want %q", in, p, ok, want)
		}
	}
	// a model download in bytes, over the old cap of 10,000,000, up to 2^53-1
	p, ok := ParseProgress([]byte(`{"done": 4500000000, "total": 9007199254740991, "unit": "bytes"}`))
	if !ok || p.Done != 4500000000 || p.Total != 9007199254740991 || p.Unit != "bytes" {
		t.Errorf("a byte count over the old cap: %+v %v", p, ok)
	}
	if p, ok := ParseProgress([]byte(`{"done": 9007199254740991, "total": 9007199254740991, "unit": "bytes"}`)); !ok || p.Fraction() != 1 {
		t.Errorf("done at the cap: %+v %v", p, ok)
	}
}

func TestProgressRate(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	// a tool that resumed: 10 of 36 were finished before the runner first looked
	p := StepProgress{Done: 10, Total: 36}.Observe(nil, t0)
	if p.Base != 10 || !p.BaseAt.Equal(t0) {
		t.Fatalf("first reading: %+v", p)
	}
	if _, ok := p.Remaining(t0.Add(time.Minute)); ok {
		t.Error("no unit finished while watched: there is no basis for an estimate")
	}
	p1 := StepProgress{Done: 11, Total: 36}.Observe(&p, t0.Add(60*time.Second))
	if _, ok := p1.Remaining(t0.Add(61 * time.Second)); ok {
		t.Error("one unit is not enough for an estimate")
	}
	same := StepProgress{Done: 11, Total: 36}.Observe(&p1, t0.Add(90*time.Second))
	if !same.At.Equal(p1.At) {
		t.Error("a reading without a change must not move the time of the last change")
	}
	p2 := StepProgress{Done: 12, Total: 36}.Observe(&same, t0.Add(120*time.Second))
	left, ok := p2.Remaining(t0.Add(120 * time.Second))
	// 2 units in 120 s is 60 s each; 24 are left
	if !ok || left != 24*60 {
		t.Errorf("remaining = %v %v, want 1440", left, ok)
	}
	if left, _ := p2.Remaining(t0.Add(150 * time.Second)); left != 24*60-30 {
		t.Errorf("time since the last change counts: %v", left)
	}
	// the tool starts over (a smaller count, or another total): the basis starts over
	again := StepProgress{Done: 3, Total: 36}.Observe(&p2, t0.Add(200*time.Second))
	if again.Base != 3 || !again.BaseAt.Equal(t0.Add(200*time.Second)) {
		t.Errorf("after a restart of the tool: %+v", again)
	}
}

func stepRec(name, outcome string, start time.Time, seconds float64) StepResult {
	end := start.Add(time.Duration(seconds * float64(time.Second)))
	r := StepResult{Name: name, Outcome: outcome, StartedAt: &start}
	if outcome != OutcomeRunning && outcome != "" {
		r.FinishedAt = &end
	}
	return r
}

func TestProgressOfAJob(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	a, b, c := Step{Tool: "fake", Args: []string{"exp1"}}, Step{Tool: "fake", Args: []string{"exp3"}}, Step{Tool: "fake", Args: []string{"exp1", "--spans", "9"}}
	job := &Job{Spec: JobSpec{Steps: []Step{a, b, c}}}
	job.Run.Steps = []StepResult{stepRec("01", OutcomeOK, now.Add(-10*time.Minute), 300), stepRec("02", OutcomeRunning, now.Add(-5*time.Minute), 0), {Name: "03"}}
	none := History{Steps: map[string][]float64{}}

	// the tool says nothing: the step is known, a fraction is not
	p := ProgressOf(job, none, now)
	if p.Step != 2 || p.Steps != 3 || p.StepsDone != 1 || p.Fraction != nil || p.Report != nil || p.EtaSeconds != nil || p.StepEtaSeconds != nil {
		t.Errorf("no report: %+v", p)
	}

	// the tool reports 9 of 36 with a rate: (1 + 0.25) / 3
	job.Run.Steps[1].Progress = &StepProgress{Done: 9, Total: 36, Unit: "spans", Base: 1, BaseAt: now.Add(-4 * time.Minute), At: now}
	p = ProgressOf(job, none, now)
	if p.Fraction == nil || *p.Fraction < 0.4166 || *p.Fraction > 0.4167 {
		t.Errorf("fraction: %+v", p.Fraction)
	}
	// 8 units in 240 s: 30 s each, 27 left
	if p.StepEtaSeconds == nil || *p.StepEtaSeconds != 27*30 {
		t.Errorf("step estimate: %+v", p.StepEtaSeconds)
	}
	if p.EtaSeconds != nil {
		t.Error("the last step has no basis yet: no estimate for the job")
	}

	// history knows the last step from three finished runs: now the job has an estimate
	h := History{Steps: map[string][]float64{StepKey(c): {100, 400, 200}, StepKey(b): {50, 60}}}
	p = ProgressOf(job, h, now)
	if p.EtaSeconds == nil || *p.EtaSeconds != 27*30+200 {
		t.Errorf("job estimate: %+v", p.EtaSeconds)
	}
	if _, ok := h.Step(b); ok {
		t.Error("two samples are not a basis")
	}

	// no report, but history knows the current step: what is left of its usual time
	job.Run.Steps[1].Progress = nil
	h.Steps[StepKey(b)] = []float64{500, 400, 450}
	p = ProgressOf(job, h, now)
	if p.Fraction != nil || p.StepEtaSeconds == nil || *p.StepEtaSeconds != 150 || *p.EtaSeconds != 350 {
		t.Errorf("history for the current step: %+v", p)
	}
	// longer than usual already: nothing negative
	job.Run.Steps[1].StartedAt = ptr(now.Add(-20 * time.Minute))
	if p = ProgressOf(job, h, now); *p.StepEtaSeconds != 0 {
		t.Errorf("over the usual time: %v", *p.StepEtaSeconds)
	}
}

func ptr[T any](v T) *T { return &v }

func TestBuildHistory(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	s := Step{Tool: "fake", Args: []string{"exp1"}}
	mk := func(outcome string, seconds, restart float64) *Job {
		j := &Job{Spec: JobSpec{Steps: []Step{s}}}
		j.Run.Steps = []StepResult{stepRec("01", outcome, now, seconds)}
		j.Run.RestartSeconds = restart
		return j
	}
	h := BuildHistory([]*Job{mk(OutcomeOK, 10, 0), mk(OutcomeFailed, 1, 40), mk(OutcomeOK, 30, 0), mk(OutcomeOK, 20, 60), mk(OutcomeCancelled, 2, 0)})
	if d, ok := h.Step(s); !ok || d != 20 {
		t.Errorf("only steps that ended well count: %v %v", d, ok)
	}
	if d, ok := h.Restart(); !ok || d != 50 {
		t.Errorf("restart median: %v %v", d, ok)
	}
	if _, ok := h.Job(JobSpec{Steps: []Step{s, {Tool: "other"}}}); ok {
		t.Error("a job with one unknown step has no basis")
	}
	if d, ok := h.Job(JobSpec{Steps: []Step{s, s}}); !ok || d != 40 {
		t.Errorf("job: %v %v", d, ok)
	}
	if _, ok := (History{}).Restart(); ok {
		t.Error("no restart seen: no basis")
	}
}

// A record whose change time is the zero time has not been seen to move: its first
// reading after that counts from now, so no duration is ever measured from the zero time.
func TestObserveZeroMovedCountsFromNow(t *testing.T) {
	t0 := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	prev := StepProgress{Done: 2, Total: 10}
	got := StepProgress{Done: 2, Total: 10}.Observe(&prev, t0)
	if got.Moved.IsZero() || !got.Moved.Equal(t0) {
		t.Errorf("moved = %v, want %v", got.Moved, t0)
	}
}
