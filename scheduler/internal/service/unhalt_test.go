package service_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The unhalt answer says what the runner does first, worked out from the halt's code: a failed
// GPU clock restore is retried first, a baseline that could not be restored is restored first,
// and otherwise the queue goes on with its next job. The halt flag is cleared either way.
func TestUnhaltSaysWhatTheRunnerDoesFirst(t *testing.T) {
	t.Parallel()
	const gpu = "the GPU clock restore is retried first; if it fails again the queue halts again"
	const base = "the baseline unit is restored first; if it fails again the queue halts again"
	cases := []struct {
		name    string
		code    string // "" leaves the queue unhalted
		pending bool   // a job waits in the main lane
		paused  bool   // the queue is paused
		want    string
	}{
		{name: "gpu clock restore", code: domain.CodeGPURestore, pending: true, want: gpu},
		{name: "baseline sha", code: domain.CodeRestoreSHA, pending: true, want: base},
		{name: "baseline health", code: domain.CodeRestoreHealth, pending: true, want: base},
		{name: "baseline props", code: domain.CodeRestoreProps, pending: true, want: base},
		{name: "foreign unit with a job waiting", code: domain.CodeForeignUnit, pending: true, want: "the queue continues with job j1"},
		{name: "foreign unit, empty queue", code: domain.CodeForeignUnit, want: "the queue is empty and waits for a job"},
		{name: "paused queue", code: domain.CodeGPURestore, pending: true, paused: true,
			want: "the queue is paused: nothing runs until it is resumed, and then " + gpu},
		{name: "not halted", want: "nothing was halted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			if tc.pending {
				e.add("j1", ram16, 5, "--spans", "1")
			}
			if tc.paused {
				if err := e.svc.Pause(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if tc.code != "" {
				if err := e.store.SetSetting(ctx, "halted", tc.code); err != nil {
					t.Fatal(err)
				}
			}
			res, err := e.svc.Unhalt(ctx)
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "message", res.Message, tc.want)
			eq(t, "halted code", res.Halted, tc.code)
			eq(t, "halt flag after the unhalt", e.halted(), "")
		})
	}
}
