// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestJobLabelsStoredAndFiltered(t *testing.T) {
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	mk := func(id string, labels map[string]string) {
		t.Helper()
		j := &domain.Job{ID: id, Owner: "o", ServerKey: "k", Spec: domain.JobSpec{Owner: "o", Labels: labels}}
		if err := s.CreateJob(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	mk("a", map[string]string{"team": "nexus", "flow/item": "wi_1"})
	mk("b", map[string]string{"team": "nexus"})
	mk("c", map[string]string{"team": "flow"})
	mk("d", nil)

	if j, err := s.GetJob(ctx, "a"); err != nil || j.Spec.Labels["flow/item"] != "wi_1" {
		t.Fatalf("stored labels: %+v %v", j, err)
	}
	ids := func(sels ...string) []string {
		t.Helper()
		ls, err := domain.ParseLabelSelectors(sels)
		if err != nil {
			t.Fatal(err)
		}
		jobs, total, err := s.ListJobs(ctx, domain.JobFilter{Labels: ls})
		if err != nil {
			t.Fatal(err)
		}
		if total != len(jobs) {
			t.Errorf("total %d for %d jobs", total, len(jobs))
		}
		var out []string
		for _, j := range jobs {
			out = append(out, j.ID)
		}
		return out
	}
	for sel, want := range map[string]int{"team=nexus": 2, "team": 3, "flow/item": 1, "team=none": 0} {
		if got := ids(sel); len(got) != want {
			t.Errorf("%s: %v, want %d jobs", sel, got, want)
		}
	}
	if got := ids("team=nexus", "flow/item=wi_1"); len(got) != 1 || got[0] != "a" {
		t.Errorf("two selectors: %v", got)
	}
	if got := ids(); len(got) != 4 {
		t.Errorf("no selector: %v", got)
	}
	// a duplicate id leaves no stray label rows behind
	if err := s.CreateJob(ctx, &domain.Job{ID: "d", Owner: "o", Spec: domain.JobSpec{Labels: map[string]string{"stray": "x"}}}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if got := ids("stray"); len(got) != 0 {
		t.Errorf("a refused job left its labels: %v", got)
	}
}

func TestWebhookStore(t *testing.T) {
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	w := domain.WebhookSubscription{ID: "wh_1", URL: "https://x/hook", Secret: "whsec_s", LabelFilter: []domain.LabelSelector{{Key: "team", Value: "nexus", HasValue: true}},
		Events: []string{domain.EventJobFinished}, CreatedAt: t0}
	if err := s.CreateWebhook(ctx, w); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateWebhook(ctx, w); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Errorf("duplicate: %v", err)
	}
	got, err := s.GetWebhook(ctx, "wh_1")
	if err != nil || got.Secret != "whsec_s" || len(got.LabelFilter) != 1 || got.Events[0] != domain.EventJobFinished || !got.CreatedAt.Equal(t0) {
		t.Fatalf("get: %+v %v", got, err)
	}

	// sequence numbers increase per subscription; the enqueue runs in the same transaction
	enqueued := 0
	for i := 1; i <= 3; i++ {
		rec, err := s.AppendWebhookEvent(ctx, "wh_1", domain.EventJobFinished, []byte(`{}`), t0, func(*sql.Tx, domain.WebhookEventRecord) error { enqueued++; return nil })
		if err != nil || rec.Seq != int64(i) || rec.WebhookID != domain.WebhookEventID("wh_1", int64(i)) {
			t.Fatalf("append %d: %+v %v", i, rec, err)
		}
	}
	if _, err := s.AppendWebhookEvent(ctx, "wh_1", domain.EventJobFinished, []byte(`{}`), t0, func(*sql.Tx, domain.WebhookEventRecord) error { return errors.New("queue down") }); err == nil {
		t.Fatal("a failed enqueue must fail the append")
	}
	if last, _ := s.LastWebhookSeq(ctx, "wh_1"); last != 3 || enqueued != 3 {
		t.Fatalf("a failed enqueue left the event: last seq %d, enqueued %d", last, enqueued)
	}
	evs, err := s.WebhookEventsAfter(ctx, "wh_1", 1, 3, 10)
	if err != nil || len(evs) != 2 || evs[0].Seq != 2 || evs[1].Seq != 3 {
		t.Fatalf("after 1: %+v %v", evs, err)
	}
	if err := s.MarkWebhookEvent(ctx, "wh_1", 1, domain.WebhookDelivered, t0); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.GetWebhookEvent(ctx, "wh_1", 1); e.Status != domain.WebhookDelivered || e.Attempts != 1 {
		t.Errorf("marked: %+v", e)
	}
	next := t0.Add(time.Minute)
	if err := s.AddWebhookDelivery(ctx, "wh_1", 2, domain.WebhookDelivery{WebhookID: "m2", Type: domain.EventJobFinished, AttemptedAt: t0, StatusCode: 500, Error: "http_status_500", NextRetryAt: &next}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddWebhookDelivery(ctx, "wh_1", 1, domain.WebhookDelivery{WebhookID: "m1", AttemptedAt: t0.Add(time.Second), StatusCode: 204}); err != nil {
		t.Fatal(err)
	}
	ds, err := s.WebhookDeliveries(ctx, "wh_1", 10)
	if err != nil || len(ds) != 2 || ds[0].WebhookID != "m1" || ds[1].NextRetryAt == nil || !ds[1].NextRetryAt.Equal(next) {
		t.Fatalf("deliveries: %+v %v", ds, err)
	}

	// pruning keeps pending events, drops sent ones and attempts older than the cutoff
	if n, err := s.PruneWebhookEvents(ctx, t0.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if _, err := s.GetWebhookEvent(ctx, "wh_1", 2); err != nil {
		t.Errorf("a pending event was pruned: %v", err)
	}
	if ds, _ := s.WebhookDeliveries(ctx, "wh_1", 10); len(ds) != 0 {
		t.Errorf("old attempts kept: %v", ds)
	}

	if err := s.DisableWebhook(ctx, "wh_1", "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendWebhookEvent(ctx, "wh_1", domain.EventJobFinished, []byte(`{}`), t0, nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("append to a disabled subscription: %v", err)
	}
	if err := s.DeleteWebhook(ctx, "wh_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetWebhookEvent(ctx, "wh_1", 2); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("events outlived their subscription: %v", err)
	}
	if err := s.DeleteWebhook(ctx, "wh_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
}

// A state change marks its lifecycle event due in the same write, collected artifacts mark
// theirs, and a job owes the events that are due and not marked queued.
func TestJobEventLedger(t *testing.T) {
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	for _, id := range []string{"a", "b"} {
		if err := s.CreateJob(ctx, &domain.Job{ID: id, Owner: "o", ServerKey: "k", Spec: domain.JobSpec{Owner: "o"}}); err != nil {
			t.Fatal(err)
		}
	}
	owed := func() map[string]int {
		t.Helper()
		list, err := s.JobsOwingEvents(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, o := range list {
			out[o.Job.ID] = o.Missing()
		}
		return out
	}
	if got := owed(); len(got) != 0 {
		t.Fatalf("pending jobs owe nothing: %v", got)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.SetJobState(ctx, "a", domain.JobInstalling))
	must(s.SetJobState(ctx, "a", domain.JobRunning))
	if got := owed(); len(got) != 1 || got["a"] != domain.JobEventBitStarted {
		t.Fatalf("after running: %v", got)
	}
	must(s.MarkJobEventsQueued(ctx, "a", domain.JobEventBitStarted|domain.JobEventBitFinished)) // finished is not due yet
	if got := owed(); len(got) != 0 {
		t.Fatalf("after the mark: %v", got)
	}
	j, _ := s.GetJob(ctx, "a")
	j.Run.Build = &domain.BuildRun{Collected: true}
	must(s.UpdateJob(ctx, j))
	must(s.SetJobState(ctx, "a", domain.JobDone))
	if got := owed(); got["a"] != domain.JobEventBitArtifacts|domain.JobEventBitFinished {
		t.Fatalf("after collecting and done (finished was marked before it was due): %v", got)
	}
	must(s.SetJobState(ctx, "b", domain.JobCancelled))
	must(s.MarkJobEventsQueued(ctx, "a", domain.JobEventBitArtifacts))
	if got := owed(); len(got) != 2 || got["a"] != domain.JobEventBitFinished || got["b"] != domain.JobEventBitFinished {
		t.Fatalf("finished owed by both: %v", got)
	}
	must(s.MarkJobEventsQueued(ctx, "a", domain.JobEventBitFinished))
	must(s.MarkJobEventsQueued(ctx, "b", domain.JobEventBitFinished))
	if got := owed(); len(got) != 0 {
		t.Fatalf("all queued: %v", got)
	}
}
