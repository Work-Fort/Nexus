package domain_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/qmuntal/stateless"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestCleanKeepsNumbersBooleansAndIDsOnly(t *testing.T) {
	var raw map[string]any
	doc := `{"span":"exp1-w1-rep1-B-none@tag","case":"w102-k3wjpm","ttft_s":1.23456,"tokens":42,"ok":true,"none":null,
	 "summary_text":"PRIVATE free text that must never leave","bad key!":1,"long":"` + strings.Repeat("x", 49) + `",
	 "nested":{"n":1,"note":"PRIVATE nested text","deep":{"a":{"b":{"c":1}},"v":2}},
	 "list":[1,"id-1","PRIVATE list text",{"k":"v"}],"long_list":[1,2,3,4,5,6,7,8,9],
	 "warmup_s":3,"draft_tokens":5,"x_global":{"a":1},"empty":{"t":"not an id"}}`
	if err := json.Unmarshal([]byte(doc), &raw); err != nil {
		t.Fatal(err)
	}
	got := domain.CleanSpan(raw)
	b, _ := json.Marshal(got)
	want := `{"case":"w102-k3wjpm","list":[1,"id-1",{"k":"v"}],"nested":{"deep":{"v":2},"n":1},"ok":true,"tokens":42,"ttft_s":1.235}`
	if string(b) != want {
		t.Errorf("cleaned span:\n got %s\nwant %s", b, want)
	}
}

func TestSafeBodyAndTitle(t *testing.T) {
	body := domain.SafeBody(map[string]any{"job": "j1", "results": "/home/u/results/j1", "span": "exp1-w1-rep1@j1", "part": "1/2",
		"error": "free text error", "exits": map[string]any{"01-fake-exp1": 0}})
	b, _ := json.Marshal(body)
	if string(b) != `{"exits":{"01-fake-exp1":0},"job":"j1","part":"1/2","results":"/home/u/results/j1","span":"exp1-w1-rep1@j1"}` {
		t.Errorf("body: %s", b)
	}
	for _, bad := range []map[string]any{{"results": "/x y"}, {"span": "a b"}, {"part": "1 of 2"}} {
		if len(domain.SafeBody(bad)) != 0 {
			t.Errorf("kept %v", bad)
		}
	}
	if got := domain.SafeTitle("job\ndone\x00 " + strings.Repeat("x", 100)); strings.ContainsAny(got, "\n\x00") || len(got) != 80 {
		t.Errorf("title %q", got)
	}
}

func TestSplitPartsStaysUnderTheLimit(t *testing.T) {
	m := map[string]any{}
	for i := 0; i < 40; i++ {
		m["key_"+strings.Repeat("k", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))] = map[string]any{"value": strings.Repeat("v", 40), "n": i}
	}
	parts := domain.SplitParts(m, 600)
	if len(parts) < 4 {
		t.Fatalf("only %d parts", len(parts))
	}
	seen := 0
	for _, p := range parts {
		b, err := json.Marshal(p)
		if err != nil || len(b) > 600 {
			t.Errorf("part of %d bytes (limit 600): %v", len(b), err)
		}
		seen += len(p)
	}
	if seen != len(m) {
		t.Errorf("%d of %d keys survived the split", seen, len(m))
	}
	if got := domain.SplitParts(map[string]any{}, 600); len(got) != 0 {
		t.Error("an empty map made parts")
	}
}

func TestJobMachineTransitions(t *testing.T) {
	state := domain.JobPending
	sm := domain.ConfigureJobMachine(
		func(context.Context) (stateless.State, error) { return state, nil },
		func(_ context.Context, s stateless.State) error { state = s.(domain.JobState); return nil })
	ctx := context.Background()
	fire := func(tr domain.JobTrigger, want domain.JobState) {
		t.Helper()
		if err := sm.FireCtx(ctx, tr); err != nil || state != want {
			t.Fatalf("trigger %d: state %s, want %s (%v)", tr, state, want, err)
		}
	}
	refuse := func(tr domain.JobTrigger) {
		t.Helper()
		before := state
		if err := sm.FireCtx(ctx, tr); err == nil || state != before {
			t.Fatalf("trigger %d was allowed in state %s", tr, before)
		}
	}
	refuse(domain.TriggerInstalled)
	refuse(domain.TriggerFinish)
	fire(domain.TriggerStart, domain.JobInstalling)
	fire(domain.TriggerRequeue, domain.JobPending)
	fire(domain.TriggerStart, domain.JobInstalling)
	fire(domain.TriggerInstalled, domain.JobRunning)
	refuse(domain.TriggerStart)
	fire(domain.TriggerResume, domain.JobInstalling)
	fire(domain.TriggerInstalled, domain.JobRunning)
	fire(domain.TriggerCollect, domain.JobCollecting)
	fire(domain.TriggerRestore, domain.JobRestoring)
	refuse(domain.TriggerResume)
	fire(domain.TriggerFinish, domain.JobDone)
	for _, tr := range []domain.JobTrigger{domain.TriggerStart, domain.TriggerCancel, domain.TriggerFail, domain.TriggerResume, domain.TriggerRequeue} {
		refuse(tr)
	}
	if !domain.JobDone.Terminal() || domain.JobRunning.Terminal() || !domain.JobRestoring.Active() || domain.JobPending.Active() {
		t.Error("Terminal/Active are wrong")
	}
	if s, err := domain.ParseJobState("collecting"); err != nil || s != domain.JobCollecting {
		t.Error("ParseJobState")
	}
}
