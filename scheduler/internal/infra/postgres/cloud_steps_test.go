// SPDX-License-Identifier: Apache-2.0
package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// dump is the content of the tables that the fenced writes change.
func dump(t *testing.T, db *sql.DB) string {
	t.Helper()
	var out strings.Builder
	for _, table := range []string{"jobs", "spans", "usage_intervals", "usage_meta", "cloud_dispatch_intents", "cloud_step_logs", "cloud_job_logs",
		"cloud_step_log_chunks", "cloud_step_log_segments", "cloud_step_objects", "cloud_step_runs"} {
		var rows string
		must(t, db.QueryRow("SELECT COALESCE(string_agg(x::text, E'\\n' ORDER BY x::text), '') FROM "+table+" x").Scan(&rows))
		fmt.Fprintf(&out, "%s:\n%s\n", table, rows)
	}
	return out.String()
}

// A new leader cannot take its epoch between another one's fence and its commit.
func TestFenceHoldsUntilTheCommit(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s, db := leader(t, dsn), admin(t, dsn)
	must(t, s.Fenced(ctx, func(*sql.Tx) error {
		tx, err := db.BeginTx(ctx, nil)
		must(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.Exec("SET LOCAL lock_timeout = '100ms'")
		must(t, err)
		_, err = tx.Exec("UPDATE scheduler_leadership SET epoch = epoch + 1")
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "55P03" {
			t.Errorf("raising the epoch during a fenced write: %v, want a lock timeout", err)
		}
		return nil
	}))
}

func TestDispatchIntent(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := leader(t, dsn)
	addJob(t, s, "j1")
	d := domain.CloudDispatch{JobID: "j1", Step: "build", Attempt: 1, Provider: "aws", SpecDigest: "d1"}
	got, created, err := s.RecordDispatch(ctx, d)
	if err != nil || !created || got.State != domain.DispatchIntended || got.TaskKey != domain.CloudTaskKey("j1", "build", 1) {
		t.Fatalf("record = %+v, %v, %v", got, created, err)
	}

	// a leader that restarts before the provider's answer finds the intent and its key
	must(t, s.Close())
	s = leader(t, dsn)
	open, err := s.OpenDispatches(ctx)
	if err != nil || len(open) != 1 || !reflect.DeepEqual(open[0], got) {
		t.Fatalf("open after a restart = %+v, %v, want %+v", open, err, got)
	}
	again, created, err := s.RecordDispatch(ctx, d)
	if err != nil || created || again.TaskKey != got.TaskKey {
		t.Fatalf("record again = %+v, %v, %v", again, created, err)
	}
	other := d
	other.SpecDigest = "d2"
	_, _, err = s.RecordDispatch(ctx, other)
	wantErr(t, "another spec", err, domain.ErrDispatchConflict)
	other = d
	other.JobID = "nope"
	_, _, err = s.RecordDispatch(ctx, other)
	wantErr(t, "no such job", err, domain.ErrNotFound)

	must(t, s.ConfirmDispatch(ctx, got.TaskKey, "task/1"))
	must(t, s.ConfirmDispatch(ctx, got.TaskKey, "task/1"))
	wantErr(t, "another task", s.ConfirmDispatch(ctx, got.TaskKey, "task/2"), domain.ErrDispatchConflict)
	wantErr(t, "unknown key", s.ConfirmDispatch(ctx, "nope", "task/1"), domain.ErrNotFound)
	if open, _ := s.OpenDispatches(ctx); len(open) != 1 || open[0].State != domain.DispatchSubmitted || open[0].TaskRef != "task/1" {
		t.Fatalf("open after the confirm = %+v", open)
	}
	must(t, s.EndDispatch(ctx, got.TaskKey, "succeeded"))
	must(t, s.EndDispatch(ctx, got.TaskKey, "failed"))
	wantErr(t, "confirm after the end", s.ConfirmDispatch(ctx, got.TaskKey, "task/1"), domain.ErrAlreadyFinished)
	if open, _ := s.OpenDispatches(ctx); len(open) != 0 {
		t.Errorf("open after the end = %+v", open)
	}
	if last, _, err := s.RecordDispatch(ctx, d); err != nil || last.Outcome != "succeeded" {
		t.Errorf("outcome = %q, %v, want the first one", last.Outcome, err)
	}
}

func TestStepLogAppendAndResume(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s, db := leader(t, dsn), admin(t, dsn)
	addJob(t, s, "j1")
	_, err := s.StepLog(ctx, "j1", "a")
	wantErr(t, "no log yet", err, domain.ErrNotFound)
	_, err = s.AppendStepLog(ctx, "nope", "a", 0, []byte("x"), domain.StepLogState{})
	wantErr(t, "no such job", err, domain.ErrNotFound)

	st := domain.StepLogState{Cursor: "c1", ReadBytes: 40, InStep: true, Trailing: true, SawMarker: true, Partial: []byte("half\x00\xff")}
	l, err := s.AppendStepLog(ctx, "j1", "a", 0, []byte("one\n"), st)
	if err != nil || l.NextSeq != 1 || l.Bytes != 4 || l.JobBytes != 4 {
		t.Fatalf("first chunk = %+v, %v", l, err)
	}
	l, err = s.AppendStepLog(ctx, "j1", "b", 0, []byte("other\n"), domain.StepLogState{})
	if err != nil || l.Bytes != 6 || l.JobBytes != 10 {
		t.Fatalf("another step = %+v, %v", l, err)
	}
	before := dump(t, db)
	for _, seq := range []int64{0, 2} { // sent twice, and one missing
		_, err = s.AppendStepLog(ctx, "j1", "a", seq, []byte("two\n"), domain.StepLogState{Cursor: "c2"})
		wantErr(t, fmt.Sprintf("chunk %d", seq), err, domain.ErrStepLogConflict)
	}
	// the last statement of the transaction fails (text cannot hold NUL): the chunk before it
	// is not kept either
	if _, err = s.AppendStepLog(ctx, "j1", "a", 1, []byte("two\n"), domain.StepLogState{Cursor: "\x00"}); err == nil {
		t.Error("a state that cannot be stored was accepted")
	}
	if after := dump(t, db); after != before {
		t.Errorf("a refused append changed something:\n%s\nbefore:\n%s", after, before)
	}

	// the next leader goes on from the same state
	must(t, s.Close())
	s = leader(t, dsn)
	l, err = s.StepLog(ctx, "j1", "a")
	if err != nil || !reflect.DeepEqual(l.State, st) || l.NextSeq != 1 || l.JobBytes != 10 {
		t.Fatalf("after a restart = %+v, %v", l, err)
	}
	if l, err = s.AppendStepLog(ctx, "j1", "a", 1, nil, domain.StepLogState{Cursor: "c9", Ended: true}); err != nil || l.NextSeq != 1 || l.Bytes != 4 || l.State.Cursor != "c9" {
		t.Errorf("only the state = %+v, %v", l, err)
	}
}

func TestStepLogsOfOneJobAddUp(t *testing.T) {
	ctx := context.Background()
	s := leader(t, testDSN(t))
	addJob(t, s, "j1")
	const steps, chunks = 8, 10
	var wg sync.WaitGroup
	for i := range steps {
		wg.Go(func() {
			for seq := range int64(chunks) {
				if _, err := s.AppendStepLog(ctx, "j1", fmt.Sprint(i), seq, []byte("0123456789"), domain.StepLogState{}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if l, err := s.StepLog(ctx, "j1", "0"); err != nil || l.Bytes != 10*chunks || l.JobBytes != 10*chunks*steps {
		t.Errorf("log = %+v, %v", l, err)
	}
}

func TestStepLogSegments(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s, db := leader(t, dsn), admin(t, dsn)
	addJob(t, s, "j1")
	var all []byte
	for i := range int64(6) {
		c := fmt.Appendf(nil, "line %d\n", i) // 7 bytes
		all = append(all, c...)
		_, err := s.AppendStepLog(ctx, "j1", "a", i, c, domain.StepLogState{})
		must(t, err)
	}
	seg := func(start, end int64) domain.StepLogSegment {
		return domain.StepLogSegment{Start: start, End: end, ObjectKey: fmt.Sprintf("logs/j1/a/%d", start), SHA256: digestOf(all[start:end])}
	}
	before := dump(t, db)
	bad := seg(0, 14)
	bad.SHA256 = digestOf([]byte("something else"))
	for name, g := range map[string]domain.StepLogSegment{"digest": bad, "inside a chunk": seg(0, 10), "gap": seg(7, 14),
		"past the end": {End: 49, ObjectKey: "k", SHA256: digestOf(all)}} {
		wantErr(t, name, s.CommitStepLogSegment(ctx, "j1", "a", g), domain.ErrStepLogConflict)
	}
	if err := s.CommitStepLogSegment(ctx, "j1", "a", domain.StepLogSegment{ObjectKey: "k"}); err == nil {
		t.Error("an empty segment was accepted")
	}
	if after := dump(t, db); after != before {
		t.Errorf("a refused segment changed something:\n%s\nbefore:\n%s", after, before)
	}

	must(t, s.CommitStepLogSegment(ctx, "j1", "a", seg(0, 14)))
	must(t, s.CommitStepLogSegment(ctx, "j1", "a", seg(0, 14))) // the answer was lost: again
	other := seg(0, 14)
	other.ObjectKey = "elsewhere"
	wantErr(t, "another object for the same range", s.CommitStepLogSegment(ctx, "j1", "a", other), domain.ErrStepLogConflict)
	must(t, s.CommitStepLogSegment(ctx, "j1", "a", seg(14, 21)))

	read := func(offset, limit int64) domain.StepLogRead {
		t.Helper()
		r, err := s.ReadStepLog(ctx, "j1", "a", offset, limit)
		must(t, err)
		return r
	}
	r := read(0, 1<<20)
	if r.Log.SegmentEnd != 21 || r.Log.Bytes != 42 || !reflect.DeepEqual(r.Segments, []domain.StepLogSegment{seg(0, 14), seg(14, 21)}) {
		t.Errorf("segments = %+v", r)
	}
	var tail []byte
	for _, c := range r.Chunks {
		if c.Start != 21+int64(len(tail)) {
			t.Errorf("chunk %d starts at %d, want %d", c.Seq, c.Start, 21+len(tail))
		}
		tail = append(tail, c.Data...)
	}
	if !bytes.Equal(tail, all[21:]) {
		t.Errorf("tail = %q, want %q", tail, all[21:])
	}
	if r := read(30, 8); len(r.Segments) != 0 || len(r.Chunks) != 2 || r.Chunks[0].Start != 28 {
		t.Errorf("from 30, 8 bytes = %+v, want the chunks at 28 and 35", r)
	}
	if r := read(21, 0); len(r.Chunks) != 1 {
		t.Errorf("a limit of 0 gave %d chunks, want the first one", len(r.Chunks))
	}

	// the log goes on after a switch
	if l, err := s.AppendStepLog(ctx, "j1", "a", 6, []byte("end\n"), domain.StepLogState{}); err != nil || l.Bytes != 46 || l.SegmentEnd != 21 {
		t.Errorf("append after the segments = %+v, %v", l, err)
	}
}

func TestStepObjects(t *testing.T) {
	ctx := context.Background()
	s := leader(t, testDSN(t))
	addJob(t, s, "j1")
	out := domain.StepObject{Step: "a", Kind: domain.StepObjectOutput, Name: "bin/x", ObjectKey: "o/1", Size: 9, SHA256: "aa"}
	span := domain.StepObject{Step: "a", Kind: domain.StepObjectSpan, Name: "spans.jsonl", ObjectKey: "o/2", Offset: 100, Size: 5, SHA256: "bb"}
	must(t, s.AddStepObjects(ctx, "j1", []domain.StepObject{span, out}))
	must(t, s.AddStepObjects(ctx, "j1", []domain.StepObject{out}))
	moved, extra := out, out
	moved.ObjectKey, extra.Name = "o/3", "new"
	wantErr(t, "another object", s.AddStepObjects(ctx, "j1", []domain.StepObject{extra, moved}), domain.ErrStepObjectConflict)
	wantErr(t, "no such job", s.AddStepObjects(ctx, "nope", []domain.StepObject{out}), domain.ErrNotFound)
	got, err := s.StepObjects(ctx, "j1")
	for i := range got {
		if got[i].CreatedAt.IsZero() {
			t.Errorf("object %d has no time", i)
		}
		got[i].CreatedAt = time.Time{}
	}
	if err != nil || !reflect.DeepEqual(got, []domain.StepObject{out, span}) {
		t.Errorf("objects = %+v, %v", got, err)
	}
}
