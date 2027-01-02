// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/notify"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/webhooks"
)

type notifier func(domain.Notification) error

func (f notifier) Notify(_ context.Context, m domain.Notification) error { return f(m) }

// The notification outbox and the webhook deliveries queue in the store's database.
func testDeliveryQueues(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	log := slog.New(slog.DiscardHandler)

	var titles []string
	fail := true
	outbox := notify.NewOutbox(s.DB(), notifier(func(m domain.Notification) error {
		if fail {
			return errors.New("down")
		}
		titles = append(titles, m.Title)
		return nil
	}), log, s.QueueFlavor())
	outbox.MinRetry, outbox.MaxRetry = time.Millisecond, time.Millisecond
	if err := outbox.Notify(ctx, domain.Notification{Title: "hello"}); err != nil {
		t.Fatal(err)
	}
	if n := outbox.Flush(ctx); n != 0 {
		t.Fatalf("delivered %d while the receiver was down", n)
	}
	if n, _ := outbox.Waiting(ctx); n != 1 {
		t.Fatalf("waiting = %d, want 1", n)
	}
	fail = false
	for i := 0; i < 100 && len(titles) == 0; i++ {
		time.Sleep(5 * time.Millisecond)
		outbox.Flush(ctx)
	}
	if n, _ := outbox.Waiting(ctx); n != 0 || len(titles) != 1 || titles[0] != "hello" {
		t.Fatalf("waiting = %d, delivered %v", n, titles)
	}

	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		got.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	mustOK(t, "webhook", s.CreateWebhook(ctx, domain.WebhookSubscription{ID: "w1", URL: srv.URL, Secret: "whsec_" + strings.Repeat("A", 32), CreatedAt: time.Now()}))
	hooks := webhooks.New(s.DB(), s, nil, log, s.QueueFlavor())
	mustOK(t, "emit", hooks.Emit(ctx, domain.JobEvent{Type: domain.EventJobFinished, At: time.Now(), JobID: "j1", Payload: &nexusv1.JobFinished{JobId: "j1", State: "done"}}))
	if n := hooks.Flush(ctx); n != 1 || got.Load() != 1 {
		t.Fatalf("flushed %d, received %d, want 1 and 1", n, got.Load())
	}
	if e, err := s.GetWebhookEvent(ctx, "w1", 1); err != nil || e.Status != domain.WebhookDelivered {
		t.Fatalf("event = %+v, %v", e, err)
	}
}

// ListPlacedBy finds exactly the head's jobs, also beside specs that are not valid JSON or
// hold characters a database may refuse.
func testPlacedByAndOddText(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for id, head := range map[string]string{"a": "head-a", "b": "head-b", "none": ""} {
		j := &domain.Job{ID: id, Owner: "o", Spec: domain.JobSpec{Steps: []domain.Step{{Tool: "t", Args: []string{"nul \x00 \"placed_by\""}}}}}
		if head != "" {
			j.Spec.PlacedBy = &domain.PlacedBy{Head: head}
		}
		mustOK(t, "create "+id, s.CreateJob(ctx, j))
	}
	jobs, err := s.ListPlacedBy(ctx, "head-a")
	if err != nil || len(jobs) != 1 || jobs[0].ID != "a" {
		t.Fatalf("placed by head-a = %v, %v", jobs, err)
	}
	j, err := s.GetJob(ctx, "a")
	mustOK(t, "get", err)
	j.Error = "exit: \xff\x00 tail"
	mustOK(t, "update with odd text", s.UpdateJob(ctx, j))
	if j, err = s.GetJob(ctx, "a"); err != nil || !strings.HasSuffix(j.Error, " tail") {
		t.Fatalf("error = %q, %v", j.Error, err)
	}
}

// Transactions that read before they write do not overlap: no sequence number, revision or
// interval is lost or taken twice, and one id is admitted once.
func testConcurrentWriters(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	const n = 12
	mustOK(t, "webhook", s.CreateWebhook(ctx, domain.WebhookSubscription{ID: "w1", URL: "http://192.0.2.1", Secret: "s", CreatedAt: time.Now()}))
	lane := domain.UsageLane{Machine: "m", Lane: "main"}
	b, raw := isoBinding(1)
	var wg sync.WaitGroup
	var admitted, created, conflicts atomic.Int32
	errs := make(chan error, 8*n)
	zero := int64(0)
	for i := range n {
		wg.Go(func() {
			_, err := s.AppendWebhookEvent(ctx, "w1", "t", []byte("{}"), time.Now(), nil)
			errs <- err
			_, err = s.UsageTransition(ctx, lane, int64(1000*(i+1)), mkOpen("main", 0, domain.UsageStep))
			errs <- err
			res, err := s.AdmitIsolated(ctx, b, raw, false, nil)
			errs <- err
			if err == nil && res.Outcome == domain.AdmitAdmitted {
				admitted.Add(1)
			}
			if err := s.CreateJob(ctx, &domain.Job{ID: "same", Owner: fmt.Sprint(i)}); err == nil {
				created.Add(1)
			} else if !errors.Is(err, domain.ErrAlreadyExists) {
				errs <- err
			}
			if _, err := s.PutPolicyRevision(ctx, domain.PolicyRevision{RawPolicy: "{}"}, &zero); errors.Is(err, domain.ErrPolicyConflict) {
				conflicts.Add(1)
			} else {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if seq, err := s.LastWebhookSeq(ctx, "w1"); err != nil || seq != n {
		t.Errorf("last seq = %d, %v, want %d", seq, err, n)
	}
	if admitted.Load() != 1 || created.Load() != 1 || conflicts.Load() != n-1 {
		t.Errorf("admitted %d, created %d, policy conflicts %d; want 1, 1, %d", admitted.Load(), created.Load(), conflicts.Load(), n-1)
	}
	if open, err := s.UsageOpen(ctx, "m"); err != nil || len(open) != 1 {
		t.Errorf("open intervals = %v, %v, want one", open, err)
	}
}
