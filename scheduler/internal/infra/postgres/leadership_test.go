// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	vmpostgres "github.com/Work-Fort/Nexus/internal/infra/postgres"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/postgres"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: error = %v, want %v", what, err, want)
	}
}

func leader(t *testing.T, dsn string) pgStore {
	t.Helper()
	s, err := openStore(dsn)
	must(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func addJob(t *testing.T, s pgStore, id string) {
	t.Helper()
	must(t, s.CreateJob(context.Background(), &domain.Job{ID: id, Owner: "o"}))
}

func TestCandidateWaitsAndTakesTheNextEpoch(t *testing.T) {
	dsn := testDSN(t)
	first := leader(t, dsn)
	epoch := first.Leadership().Epoch()

	// while the first one leads, a candidate gets nowhere
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if s, err := postgres.Open(ctx, dsn, quiet()); !errors.Is(err, context.DeadlineExceeded) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("second leader: %v, want a wait until the deadline", err)
	}
	must(t, first.Ping(context.Background()))

	got := make(chan pgStore, 1)
	errs := make(chan error, 1)
	go func() {
		s, err := openStore(dsn)
		if err != nil {
			errs <- err
			return
		}
		got <- s
	}()
	must(t, first.Close())
	select {
	case s := <-got:
		defer func() { _ = s.Close() }()
		if e := s.Leadership().Epoch(); e != epoch+1 {
			t.Errorf("epoch = %d, want %d", e, epoch+1)
		}
	case err := <-errs:
		t.Fatal(err)
	}
}

// Schedulers in two schemas of one database each have a leader of their own.
func TestLeadersOfTwoSchemas(t *testing.T) {
	a, b := leader(t, testDSN(t)), leader(t, testDSN(t))
	if a.Leadership().Epoch() != 1 || b.Leadership().Epoch() != 1 {
		t.Errorf("epochs %d and %d, want 1 and 1", a.Leadership().Epoch(), b.Leadership().Epoch())
	}
}

func TestLostConnectionEndsTheLeadershipAtOnce(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := leader(t, dsn)
	addJob(t, s, "j1")
	// the backend that holds the session lock, among those of this schema's key
	db := admin(t, dsn)
	var pid int
	must(t, db.QueryRow(`SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a USING (pid)
		WHERE l.locktype = 'advisory' AND l.granted AND (l.classid::bigint << 32 | l.objid::bigint) = $1`, postgres.LeaderKey(t, db)).Scan(&pid))
	start := time.Now()
	if _, err := db.Exec("SELECT pg_terminate_backend($1)", pid); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Leadership().Lost():
	case <-time.After(5 * time.Second):
		t.Fatal("the loss was not noticed")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("noticed after %v, want at once (not at the next check)", d)
	}
	wantErr(t, "Err", s.Leadership().Err(), domain.ErrLeadershipLost)
	wantErr(t, "Ping", s.Ping(ctx), domain.ErrLeadershipLost)
	wantErr(t, "write", s.SetJobState(ctx, "j1", domain.JobDone), domain.ErrLeadershipLost)
	if st, err := s.JobState(ctx, "j1"); err != nil || st != domain.JobPending {
		t.Errorf("state = %v, %v; want pending", st, err)
	}
	// and the lock is free for the next one
	if next := leader(t, dsn); next.Leadership().Epoch() != 2 {
		t.Errorf("next epoch = %d", next.Leadership().Epoch())
	}
}

// A former leader that does not know it yet (its connection still looks alive) commits
// nothing: the epoch in the database refuses each kind of write.
func TestStaleEpochCommitsNothing(t *testing.T) {
	ctx := context.Background()
	key := domain.CloudTaskKey("j1", "build", 1)
	data := []byte("hello\n")
	writes := map[string]func(s pgStore) error{
		"create job":  func(s pgStore) error { return s.CreateJob(ctx, &domain.Job{ID: "new", Owner: "o"}) },
		"job state":   func(s pgStore) error { return s.SetJobState(ctx, "j1", domain.JobDone) },
		"step status": func(s pgStore) error { return s.UpdateJob(ctx, &domain.Job{ID: "j1", Error: "x"}) },
		"queue order": func(s pgStore) error { return s.SetPositions(ctx, map[string]int{"j1": 3}) },
		"span": func(s pgStore) error {
			_, err := s.SaveSpan(ctx, domain.Span{JobID: "j1", Step: "s", Name: "n", Data: json.RawMessage("{}")})
			return err
		},
		"usage": func(s pgStore) error {
			_, err := s.UsageTransition(ctx, domain.UsageLane{Machine: "m", Lane: "main"}, 5, &domain.UsageInterval{Kind: domain.UsageStep})
			return err
		},
		"isolated": func(s pgStore) error { _, err := s.RevokeActiveChannelGrants(ctx, "x"); return err },
		"new dispatch": func(s pgStore) error {
			_, _, err := s.RecordDispatch(ctx, domain.CloudDispatch{JobID: "j1", Step: "build", Attempt: 2, Provider: "p", SpecDigest: "d"})
			return err
		},
		"confirm":      func(s pgStore) error { return s.ConfirmDispatch(ctx, key, "task/1") },
		"end dispatch": func(s pgStore) error { return s.EndDispatch(ctx, key, "ok") },
		"log": func(s pgStore) error {
			_, err := s.AppendStepLog(ctx, "j1", "build", 1, data, domain.StepLogState{Cursor: "c2"})
			return err
		},
		"cursor only": func(s pgStore) error {
			_, err := s.AppendStepLog(ctx, "j1", "build", 1, nil, domain.StepLogState{Cursor: "c2"})
			return err
		},
		"segment": func(s pgStore) error {
			return s.CommitStepLogSegment(ctx, "j1", "build", domain.StepLogSegment{End: 6, ObjectKey: "k", SHA256: digestOf(data)})
		},
		"objects": func(s pgStore) error {
			return s.AddStepObjects(ctx, "j1", []domain.StepObject{{Step: "build", Kind: domain.StepObjectOutput, Name: "o", ObjectKey: "k"}})
		},
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			dsn := testDSN(t)
			s, db := leader(t, dsn), admin(t, dsn)
			addJob(t, s, "j1")
			_, _, err := s.RecordDispatch(ctx, domain.CloudDispatch{JobID: "j1", Step: "build", Attempt: 1, Provider: "p", SpecDigest: "d"})
			must(t, err)
			_, err = s.AppendStepLog(ctx, "j1", "build", 0, data, domain.StepLogState{Cursor: "c1"})
			must(t, err)

			_, err = db.Exec("UPDATE scheduler_leadership SET epoch = epoch + 1") // the next leader
			must(t, err)
			before := dump(t, db)
			wantErr(t, name, write(s), domain.ErrLeadershipLost)
			if after := dump(t, db); after != before {
				t.Errorf("a stale write committed:\n%s\nbefore:\n%s", after, before)
			}
			select {
			case <-s.Leadership().Lost():
			default:
				t.Error("the refused write did not end the leadership")
			}
		})
	}
}

func TestReadOnlyStoreRefusesWrites(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	ro, err := postgres.OpenReadOnly(ctx, dsn) // not even migrated
	must(t, err)
	if tools, err := ro.ListConfigTools(ctx); err != nil || len(tools) != 0 {
		t.Errorf("tools of an empty database = %v, %v", tools, err)
	}
	must(t, ro.Close())

	s := leader(t, dsn)
	must(t, s.PutConfigTool(ctx, "echo", json.RawMessage(`{"argv":["/bin/echo"]}`)))
	ro, err = postgres.OpenReadOnly(ctx, dsn) // beside the leader
	must(t, err)
	defer func() { _ = ro.Close() }()
	if tools, err := ro.ListConfigTools(ctx); err != nil || len(tools) != 1 {
		t.Errorf("tools = %v, %v", tools, err)
	}
	wantErr(t, "write", ro.SetSetting(ctx, "k", "v"), domain.ErrNotLeader)
	wantErr(t, "dispatch", ro.EndDispatch(ctx, "k", ""), domain.ErrNotLeader)
}

// The VM service and the scheduler can share a database: their tables and their migration
// versions stay apart.
func TestSharesADatabaseWithTheVMStore(t *testing.T) {
	dsn := testDSN(t)
	vm, err := vmpostgres.Open(dsn)
	must(t, err)
	defer func() { _ = vm.Close() }()
	s := leader(t, dsn)
	addJob(t, s, "j1")
	again, err := vmpostgres.Open(dsn)
	must(t, err)
	must(t, again.Close())
}

func TestOpenErrorsHideThePassword(t *testing.T) {
	for _, dsn := range []string{"postgres://u:sekret@127.0.0.1:1/db", "postgres://u:sekret@127.0.0.1:x/db"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := postgres.Open(ctx, dsn, quiet())
		cancel()
		if err == nil || strings.Contains(err.Error(), "sekret") {
			t.Errorf("error = %v, want one without the password", err)
		}
	}
}
