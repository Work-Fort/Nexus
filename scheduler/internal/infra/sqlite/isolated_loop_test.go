package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Head and member rows share a table; each loop query sees only its own kind.
func TestIsolatedLoopSeparatesHeadAndMemberJobs(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	raw := []byte(`{"id":"hj","isolation":{"profile":1}}`)
	in := domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1, Version: 1, RetriesLeft: 1}
	if err := s.CreateIsolatedHeadJob(ctx, "hj", raw, domain.IsolationReq{Profile: 1}, in); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateIsolatedHeadJob(ctx, "hj", raw, domain.IsolationReq{Profile: 1}, in); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate id: %v", err)
	}
	b, mraw := isoBinding(1)
	isoAdmit(t, s, b, mraw, domain.AdmitAdmitted)
	mem, err := s.IsolatedPendingMemberJobs(ctx)
	if err != nil || len(mem) != 1 || mem[0].ID != b.MemberJobID || mem[0].Attempt != 1 {
		t.Fatalf("member jobs: %+v %v", mem, err)
	}
	head, err := s.IsolatedOpenHeadJobs(ctx)
	if err != nil || len(head) != 1 || head[0].ID != "hj" || head[0].ChangedAt.IsZero() {
		t.Fatalf("head jobs: %+v %v", head, err)
	}
	if err := s.FinishIsolatedHeadJob(ctx, b.MemberJobID, domain.IsolatedHeadIntent{}, "failed", "x"); err == nil {
		t.Fatal("ended a member job through the head's method")
	}
	Claimed := s.PreExecuteIsolated
	if err := Claimed(ctx, b.MemberJobID, available); err != nil {
		t.Fatal(err)
	}
	if mem, _ = s.IsolatedPendingMemberJobs(ctx); len(mem) != 0 {
		t.Fatalf("a claimed job is still pending: %+v", mem)
	}
}

// job.finished is owed once per generation, survives a restart, and a late mark of generation 1
// never swallows generation 2's event.
func TestIsolatedHeadFinishedEventPerGeneration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s := openIsolated(t, path)
	in := domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1, Version: 1, RetriesLeft: 1}
	if err := s.CreateIsolatedHeadJob(ctx, "hj", []byte(`{"id":"hj","isolation":{"profile":1}}`), domain.IsolationReq{Profile: 1}, in); err != nil {
		t.Fatal(err)
	}
	owing := func(want uint64) {
		t.Helper()
		got, err := s.IsolatedHeadJobsOwingFinished(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want == 0 && len(got) == 0 {
			return
		}
		if len(got) != 1 || got[0].ID != "hj" || got[0].Generation != want {
			t.Fatalf("owing %+v, want generation %d", got, want)
		}
	}
	owing(0)
	stale := in
	stale.Version = 9
	if err := s.FinishIsolatedHeadJob(ctx, "hj", stale, "failed", "x"); !errors.Is(err, domain.ErrIsolatedCASConflict) {
		t.Fatalf("stale intent: %v", err)
	}
	if err := s.FinishIsolatedHeadJob(ctx, "hj", in, "running", ""); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("non-terminal: %v", err)
	}
	if err := s.FinishIsolatedHeadJob(ctx, "hj", in, "failed", "isolated_attempt_failed"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIsolatedHeadJob(ctx, "hj", in, "done", ""); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Fatalf("ended twice: %v", err)
	}
	_ = s.Close()
	s = openIsolated(t, path)
	owing(1)
	if err := s.MarkIsolatedFinishedQueued(ctx, "hj", 1); err != nil {
		t.Fatal(err)
	}
	owing(0)

	next := in
	next.HeadGeneration, next.Version = 2, 2
	if err := s.CASIsolatedHeadIntent(ctx, "hj", in, next); err != nil {
		t.Fatal(err)
	}
	owing(0) // reopened, not ended
	if open, err := s.IsolatedOpenHeadJobs(ctx); err != nil || len(open) != 1 {
		t.Fatalf("requeued job is not open: %+v %v", open, err)
	}
	if err := s.FinishIsolatedHeadJob(ctx, "hj", next, "done", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkIsolatedFinishedQueued(ctx, "hj", 1); err != nil {
		t.Fatal(err)
	}
	owing(2)
}
