package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	_ "modernc.org/sqlite"
)

func newTestStore(t *testing.T) domain.Store {
	t.Helper()
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var (
	baseline = domain.ServerSpec{Baseline: true}
	variantA = domain.ServerSpec{Flags: map[string]domain.FlagEdit{"--cache-ram-bytes": {Value: "17179869184"}}}
	variantB = domain.ServerSpec{Flags: map[string]domain.FlagEdit{"--cache-ram-bytes": {Value: "8589934592"}}}
)

var clock = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func add(t *testing.T, s domain.Store, id string, prio int, server domain.ServerSpec) *domain.Job {
	t.Helper()
	clock = clock.Add(time.Second)
	j := &domain.Job{ID: id, Owner: "tester", Priority: prio, ServerKey: server.Key(), SubmittedAt: clock,
		Spec: domain.JobSpec{ID: id, Owner: "tester", Priority: prio, Server: server, Steps: []domain.Step{{Tool: "fake", Args: []string{"exp1"}}}}}
	if err := s.CreateJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	return j
}

// drain takes jobs in queue order, finishing each one, and returns their ids.
func drain(t *testing.T, s domain.Store, installed string) string {
	t.Helper()
	ctx := context.Background()
	var order []string
	for {
		j, err := s.NextPending(ctx, domain.LaneMain, installed)
		if errors.Is(err, domain.ErrNotFound) {
			return strings.Join(order, " ")
		}
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, j.ID)
		installed = j.ServerKey // the runner installs the job's configuration
		if err := s.SetJobState(ctx, j.ID, domain.JobDone); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNextPendingOrder(t *testing.T) {
	cases := []struct {
		name      string
		installed domain.ServerSpec
		jobs      []struct {
			id     string
			prio   int
			server domain.ServerSpec
		}
		want string
	}{
		{"priority first, then submit order", baseline, []struct {
			id     string
			prio   int
			server domain.ServerSpec
		}{{"low", 1, baseline}, {"high-first", 5, baseline}, {"high-second", 5, baseline}, {"mid", 3, baseline}, {"negative", -100, baseline}},
			"high-first high-second mid low negative"},
		{"among equal priority, the installed configuration goes first", variantA, []struct {
			id     string
			prio   int
			server domain.ServerSpec
		}{{"b1", 5, variantB}, {"a1", 5, variantA}, {"b2", 5, variantB}, {"a2", 5, variantA}},
			"a1 a2 b1 b2"},
		{"a matching configuration never overrides priority", variantA, []struct {
			id     string
			prio   int
			server domain.ServerSpec
		}{{"a-low", 1, variantA}, {"b-high", 9, variantB}, {"a-mid", 5, variantA}, {"b-mid", 5, variantB}},
			// b-high first although A is installed; that installs B, so b-mid then beats a-mid
			"b-high b-mid a-mid a-low"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newTestStore(t)
			for _, j := range c.jobs {
				add(t, s, j.id, j.prio, j.server)
			}
			if got := drain(t, s, c.installed.Key()); got != c.want {
				t.Errorf("order = %s\n  want  %s", got, c.want)
			}
		})
	}
}

func TestSetPriorityOnlyWhilePending(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	add(t, s, "first", 0, baseline)
	add(t, s, "second", 0, baseline)
	if err := s.SetPriority(ctx, "second", 7); err != nil {
		t.Fatal(err)
	}
	if j, _ := s.NextPending(ctx, domain.LaneMain, ""); j.ID != "second" || j.Priority != 7 {
		t.Errorf("next = %s (priority %d)", j.ID, j.Priority)
	}
	for _, st := range []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobDone, domain.JobCancelled} {
		if err := s.SetJobState(ctx, "second", st); err != nil {
			t.Fatal(err)
		}
		if err := s.SetPriority(ctx, "second", 9); !errors.Is(err, domain.ErrNotPending) {
			t.Errorf("state %s: %v", st, err)
		}
	}
	if j, _ := s.GetJob(ctx, "second"); j.Priority != 7 {
		t.Errorf("priority changed to %d on a job that is not pending", j.Priority)
	}
	if err := s.SetPriority(ctx, "nobody", 1); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown job: %v", err)
	}
}

func TestJobRoundTripListAndCounts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	j := add(t, s, "", 3, variantA)
	if !strings.HasPrefix(j.ID, "job_") || len(j.ID) != 40 || j.Spec.ID != j.ID {
		t.Errorf("assigned id %q", j.ID)
	}
	add(t, s, "named", 0, baseline)
	if err := s.CreateJob(ctx, &domain.Job{ID: "named", Owner: "x", ServerKey: "k"}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Errorf("duplicate id: %v", err)
	}
	if _, err := s.GetJob(ctx, "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown job: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	exit := 3
	j.StartedAt, j.Error = &now, "step_failed"
	j.Run = domain.RunRecord{ServerSHA: "abc", Restarted: true, Steps: []domain.StepResult{{Name: "01-fake-exp1", Tool: "fake", Outcome: domain.OutcomeFailed, Exit: &exit}},
		Journal: &domain.JournalCounts{Counts: map[string]int{"capture_refused:byte_capacity": 2}, ByteCapacity: 2}}
	if err := s.UpdateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestCancel(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetJobState(ctx, j.ID, domain.JobRunning); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetJob(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != domain.JobRunning || !got.CancelRequested || got.Priority != 3 || !got.StartedAt.Equal(now) || got.Error != "step_failed" ||
		*got.Run.Steps[0].Exit != 3 || got.Run.Journal.Counts["capture_refused:byte_capacity"] != 2 ||
		got.Spec.Server.Flags["--cache-ram-bytes"].Value != "17179869184" || got.ServerKey != variantA.Key() {
		t.Errorf("round trip lost something: %+v", got)
	}

	all, total, err := s.ListJobs(ctx, domain.JobFilter{Limit: 10})
	if err != nil || total != 2 || all[0].ID != j.ID || all[1].ID != "named" {
		t.Errorf("list: active job first, then pending: total %d, %v", total, err)
	}
	page, total, _ := s.ListJobs(ctx, domain.JobFilter{Limit: 1, Offset: 1})
	if total != 2 || len(page) != 1 || page[0].ID != "named" {
		t.Errorf("paging: %d of %d", len(page), total)
	}
	pending, total, _ := s.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPending}, Owner: "tester"})
	if total != 1 || pending[0].ID != "named" {
		t.Errorf("filter by state and owner: %d", total)
	}
	if none, total, _ := s.ListJobs(ctx, domain.JobFilter{Owner: "someone-else"}); total != 0 || len(none) != 0 {
		t.Error("owner filter")
	}
	counts, err := s.CountJobs(ctx)
	if err != nil || counts[domain.JobRunning] != 1 || counts[domain.JobPending] != 1 {
		t.Errorf("counts %v %v", counts, err)
	}
}

func TestSpansAndSettings(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	add(t, s, "j", 0, baseline)
	sp := domain.Span{JobID: "j", Step: "01-fake-exp1", Name: "exp1-w1@j", Data: []byte(`{"n":1}`)}
	if isNew, err := s.SaveSpan(ctx, sp); err != nil || !isNew {
		t.Fatalf("first save: %v %v", isNew, err)
	}
	if isNew, err := s.SaveSpan(ctx, sp); err != nil || isNew {
		t.Fatalf("a span was stored twice: %v %v", isNew, err)
	}
	spans, err := s.ListSpans(ctx, "j")
	if err != nil || len(spans) != 1 || string(spans[0].Data) != `{"n":1}` {
		t.Errorf("spans: %v %v", spans, err)
	}

	if _, ok, err := s.GetSetting(ctx, "paused"); ok || err != nil {
		t.Error("an unset setting exists")
	}
	_ = s.SetSetting(ctx, "paused", "1")
	_ = s.SetSetting(ctx, "paused", "2")
	if v, ok, _ := s.GetSetting(ctx, "paused"); !ok || v != "2" {
		t.Errorf("setting = %q", v)
	}
	_ = s.DeleteSetting(ctx, "paused")
	if _, ok, _ := s.GetSetting(ctx, "paused"); ok {
		t.Error("setting not deleted")
	}
	if err := s.Ping(ctx); err != nil {
		t.Error(err)
	}
}

func TestDatabaseSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.db")
	first, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var s domain.Store = first
	add(t, s, "kept", 4, variantB)
	_ = s.Close()
	second, err := sqlite.Open(path) // migrations run again without harm
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	if j, err := second.GetJob(context.Background(), "kept"); err != nil || j.Priority != 4 {
		t.Errorf("job lost across a reopen: %v", err)
	}
}

// The lane is stored with each job: the listing, the next pending job and the counts see
// only the lane asked for. A row written before the lane column existed is a main job.
func TestLanesAreStoredAndSeparate(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	add(t, s, "m1", 0, baseline)
	bg := &domain.Job{ID: "b1", Owner: "tester", SubmittedAt: clock, ServerKey: domain.ServerSpec{Any: true}.Key(),
		Spec: domain.JobSpec{ID: "b1", Owner: "tester", Lane: domain.LaneBackground, Server: domain.ServerSpec{Any: true},
			Steps: []domain.Step{{Tool: "fetch", Args: []string{"exp1"}}}}}
	if err := s.CreateJob(ctx, bg); err != nil {
		t.Fatal(err)
	}
	jobs, total, err := s.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneBackground, Limit: 10})
	if err != nil || total != 1 || len(jobs) != 1 || jobs[0].ID != "b1" {
		t.Errorf("background listing: %d %v %v", total, jobs, err)
	}
	if next, err := s.NextPending(ctx, domain.LaneMain, ""); err != nil || next.ID != "m1" {
		t.Errorf("next main: %v %v", next, err)
	}
	if next, err := s.NextPending(ctx, domain.LaneBackground, ""); err != nil || next.ID != "b1" {
		t.Errorf("next background: %v %v", next, err)
	}
	if got, _ := s.PendingInOrder(ctx, domain.LaneBackground, ""); len(got) != 1 {
		t.Errorf("background order: %d", len(got))
	}
	if c, _ := s.CountJobsIn(ctx, domain.LaneBackground); c[domain.JobPending] != 1 {
		t.Errorf("background counts: %v", c)
	}
	if c, _ := s.CountJobsIn(ctx, domain.LaneMain); c[domain.JobPending] != 1 {
		t.Errorf("main counts: %v", c)
	}
	db := s.(*sqlite.Store).DB()
	if _, err := db.ExecContext(ctx, "INSERT INTO jobs (id, owner, priority, attempt, retry_of, state, server_key, submitted_at, spec, run) VALUES ('old', 'tester', 0, 1, '', 0, 'k', 1, '{\"owner\":\"tester\",\"steps\":[]}', '{}')"); err != nil {
		t.Fatal(err)
	}
	old, err := s.GetJob(ctx, "old")
	if err != nil || old.Spec.LaneName() != domain.LaneMain {
		t.Errorf("a row from before the lane is a main job: %v %v", old, err)
	}
	if got, _, _ := s.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneBackground, Limit: 10}); len(got) != 1 {
		t.Errorf("the old row is not in the background lane: %d", len(got))
	}
}

// A stored job whose server block no longer passes today's policy (a forbidden flag) or whose
// spec is corrupt must not break reads: it is listed, shown and cancellable, and the queue
// behind it keeps moving.
func TestStoredInvalidAndCorruptSpecsStayReadable(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "n.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	bad := domain.ServerSpec{Engine: "e", ImageTag: "t", Flags: map[string]domain.FlagEdit{"--host": {Value: "0.0.0.0"}, "--rpc": {Value: "a:1,b:2"}}}
	add(t, s, "bad", 0, bad)
	add(t, s, "corrupt", 0, baseline)
	add(t, s, "ok", 0, baseline)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, "UPDATE jobs SET spec = '{not json' WHERE id = 'corrupt'"); err != nil {
		t.Fatal(err)
	}
	jobs, total, err := s.ListJobs(ctx, domain.JobFilter{})
	if err != nil || total != 3 || len(jobs) != 2 {
		t.Fatalf("list: %v total=%d n=%d", err, total, len(jobs))
	}
	j, err := s.GetJob(ctx, "bad")
	if err != nil || j.Spec.Server.Flags["--rpc"].Value != "a:1,b:2" {
		t.Fatalf("get bad: %v %+v", err, j)
	}
	if j, err := s.GetJob(ctx, "corrupt"); err != nil || j.ID != "corrupt" {
		t.Fatalf("get corrupt: %v", err)
	}
	pend, err := s.PendingInOrder(ctx, domain.LaneMain, "")
	if err != nil || len(pend) != 2 {
		t.Fatalf("pending: %v n=%d", err, len(pend))
	}
	for _, id := range []string{"bad", "corrupt"} {
		if _, err := s.JobState(ctx, id); err != nil {
			t.Fatalf("state %s: %v", id, err)
		}
	}
}
