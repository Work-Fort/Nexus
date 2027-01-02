// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestStepRuns(t *testing.T) {
	ctx := context.Background()
	s := leader(t, testDSN(t))
	addJob(t, s, "j1")
	if _, err := s.StepRun(ctx, "j1", "build"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("a step that never started: %v, want ErrNotFound", err)
	}
	if err := s.StartStepRun(ctx, "nope", "build", "u1"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("a step of no job: %v, want ErrNotFound", err)
	}
	must(t, s.StartStepRun(ctx, "j1", "build", "u1"))
	_, err := s.AppendStepLog(ctx, "j1", "build", 0, []byte("abc"), domain.StepLogState{Cursor: "c1", InStep: true})
	must(t, err)
	must(t, s.StartStepRun(ctx, "j1", "build", "u1")) // the same unit goes on
	if l, err := s.StepLog(ctx, "j1", "build"); err != nil || l.State.Cursor != "c1" {
		t.Errorf("log after the same start = %+v, %v", l, err)
	}
	must(t, s.EndStepRun(ctx, "j1", "build", "u1", []byte(`{"exit":3}`)))
	must(t, s.EndStepRun(ctx, "j1", "build", "u1", []byte(`{"exit":0}`))) // the first result stays
	if r, err := s.StepRun(ctx, "j1", "build"); err != nil || r.Unit != "u1" || string(r.Status) != `{"exit":3}` || r.StartedAt.IsZero() {
		t.Errorf("run = %+v (%s), %v", r, r.Status, err)
	}
	if err := s.EndStepRun(ctx, "j1", "build", "u0", []byte("x")); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("the result of another unit: %v, want ErrNotFound", err)
	}
	must(t, s.StartStepRun(ctx, "j1", "build", "u2")) // another task: its log is read from the start
	l, err := s.StepLog(ctx, "j1", "build")
	if err != nil || l.State.Cursor != "" || l.State.InStep || l.Bytes != 3 || l.NextSeq != 1 {
		t.Errorf("log after another start = %+v, %v", l, err)
	}
	if r, err := s.StepRun(ctx, "j1", "build"); err != nil || r.Unit != "u2" || len(r.Status) != 0 {
		t.Errorf("run after another start = %+v, %v", r, err)
	}
}

func TestStepLogBacklogAndObjects(t *testing.T) {
	ctx := context.Background()
	s := leader(t, testDSN(t))
	addJob(t, s, "j1")
	addJob(t, s, "j2")
	for _, job := range []string{"j1", "j2"} {
		_, err := s.AppendStepLog(ctx, job, "build", 0, []byte("12345"), domain.StepLogState{})
		must(t, err)
	}
	if n, err := s.StepLogBacklog(ctx); err != nil || n != 10 {
		t.Errorf("backlog = %d, %v; want 10", n, err)
	}
	must(t, s.CommitStepLogSegment(ctx, "j1", "build", domain.StepLogSegment{End: 5, ObjectKey: "k", SHA256: digestOf([]byte("12345"))}))
	if n, err := s.StepLogBacklog(ctx); err != nil || n != 5 {
		t.Errorf("backlog after a segment = %d, %v; want 5", n, err)
	}
	if p, err := s.PendingStepLogs(ctx, 0, 10); err != nil || len(p) != 1 || p[0] != (domain.StepLogRef{JobID: "j2", Step: "build", Backlog: 5}) {
		t.Errorf("pending = %+v, %v", p, err)
	}
	if p, err := s.PendingStepLogs(ctx, 1e12, 10); err != nil || len(p) != 0 {
		t.Errorf("pending for long = %+v, %v", p, err)
	}
	if l, err := s.StepLogs(ctx, "j1"); err != nil || len(l) != 1 || l[0].Step != "build" || l[0].Bytes != 5 {
		t.Errorf("logs = %+v, %v", l, err)
	}

	must(t, s.AddStepObjects(ctx, "j1", []domain.StepObject{
		{Step: "build", Kind: domain.StepObjectOutput, Name: "a", ObjectKey: "k1", Size: 1, SHA256: digestOf([]byte("a"))},
		{Step: "build", Kind: domain.StepObjectSpan, Name: "s", ObjectKey: "k2", Size: 1, SHA256: digestOf([]byte("b"))}}))
	must(t, s.RemoveStepObjects(ctx, "j1", domain.StepObjectOutput))
	if o, err := s.StepObjects(ctx, "j1"); err != nil || len(o) != 1 || o[0].Name != "s" {
		t.Errorf("objects left = %+v, %v", o, err)
	}
}
