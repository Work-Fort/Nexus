// SPDX-License-Identifier: Apache-2.0
package webhooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// specSecret and the vector below are the Standard Webhooks specification's test vector.
const specSecret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"

// receiver is a test endpoint: it answers each request with the next status of codes (the
// last one repeats) and keeps what it got.
type receiver struct {
	mu    sync.Mutex
	codes []int
	got   []got
	srv   *httptest.Server
}

type got struct {
	header http.Header
	body   []byte
}

func newReceiver(t *testing.T, codes ...int) *receiver {
	r := &receiver{codes: codes}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.got = append(r.got, got{header: req.Header.Clone(), body: b})
		code := r.codes[0]
		if len(r.codes) > 1 {
			r.codes = r.codes[1:]
		}
		r.mu.Unlock()
		if code == http.StatusFound {
			http.Redirect(w, req, "/elsewhere", code)
			return
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) requests() []got {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]got{}, r.got...)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testStore is the dispatcher's store with the database it lives in (for the queue).
type testStore interface {
	Store
	DB() *sql.DB
}

func newDispatcher(t *testing.T) (*Dispatcher, testStore, *clock) {
	t.Helper()
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c := &clock{t: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	d := New(s.DB(), s, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.Now = c.now
	return d, s, c
}

func event(typ string, labels map[string]string, at time.Time) domain.JobEvent {
	return domain.JobEvent{Type: typ, At: at, Labels: labels, JobID: "j1", Payload: &nexusv1.JobFinished{
		Meta: &commonv1.EventMeta{Source: "nexus", Subject: "j1"}, JobId: "j1", Labels: labels, State: "done", At: timestamppb.New(at),
	}}
}

func TestSignatureMatchesTheSpecVector(t *testing.T) {
	// the library itself, on the spec's vector
	wh, err := standardwebhooks.NewWebhook(specSecret)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := wh.Sign("msg_p5jXN8AQM9LWM0D4loKWxJek", time.Unix(1614265330, 0), []byte(`{"test": 2432232314}`))
	if err != nil || sig != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Fatalf("spec vector: %s %v", sig, err)
	}

	// and the headers a delivery carries, for the same id, time and body
	rcv := newReceiver(t, http.StatusNoContent)
	d, _, _ := newDispatcher(t)
	d.Now = func() time.Time { return time.Unix(1614265330, 0) }
	code, err := d.request(context.Background(), domain.WebhookSubscription{URL: rcv.srv.URL, Secret: specSecret},
		domain.WebhookEventRecord{WebhookID: "msg_p5jXN8AQM9LWM0D4loKWxJek", Body: []byte(`{"test": 2432232314}`)}, d.now())
	if err != nil || code != http.StatusNoContent {
		t.Fatalf("request: %d %v", code, err)
	}
	h := rcv.requests()[0].header
	if h.Get("webhook-id") != "msg_p5jXN8AQM9LWM0D4loKWxJek" || h.Get("webhook-timestamp") != "1614265330" ||
		h.Get("webhook-signature") != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", h)
	}
}

func TestEmitDeliversSignedEnvelopeOnce(t *testing.T) {
	rcv := newReceiver(t, http.StatusOK)
	d, _, c := newDispatcher(t)
	d.Now = time.Now // the receiver verifies the timestamp against the real clock
	ctx := context.Background()
	created, err := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL, LabelFilter: []string{"team=nexus"}})
	if err != nil {
		t.Fatal(err)
	}
	if !domain.ValidWebhookSecret(created.Secret) {
		t.Fatalf("generated secret %q", created.Secret)
	}
	other, err := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL, Events: []string{domain.EventJobStarted}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(ctx, event(domain.EventJobFinished, map[string]string{"team": "nexus"}, c.now())); err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(ctx, event(domain.EventJobFinished, map[string]string{"team": "flow"}, c.now())); err != nil {
		t.Fatal(err)
	}
	if n := d.Flush(ctx); n != 1 {
		t.Fatalf("flushed %d, want 1 (only the first event matches only the first subscription)", n)
	}
	if n := d.Flush(ctx); n != 0 {
		t.Errorf("a delivered event was sent again: %d", n)
	}
	reqs := rcv.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests: %d", len(reqs))
	}
	wh, _ := standardwebhooks.NewWebhook(created.Secret)
	if err := wh.Verify(reqs[0].body, reqs[0].header); err != nil {
		t.Errorf("the receiver cannot verify the delivery: %v", err)
	}
	var fin nexusv1.JobFinished
	typ, ts, err := wire.UnmarshalStandardWebhook(reqs[0].body, &fin)
	if err != nil || typ != domain.EventJobFinished || fin.GetJobId() != "j1" || ts.IsZero() ||
		fin.GetMeta().GetSource() != "nexus" || fin.GetMeta().GetSubject() != "j1" || fin.GetLabels()["team"] != "nexus" {
		t.Errorf("envelope: %s %v %v %v", typ, ts, &fin, err)
	}
	if reqs[0].header.Get("webhook-id") != domain.WebhookEventID(created.ID, 1) {
		t.Errorf("webhook-id %s", reqs[0].header.Get("webhook-id"))
	}
	ds, _ := d.WebhookDeliveries(ctx, created.ID, 10)
	if len(ds) != 1 || ds[0].StatusCode != 200 || ds[0].Error != "" {
		t.Errorf("deliveries: %+v", ds)
	}
	if ds, _ := d.WebhookDeliveries(ctx, other.ID, 10); len(ds) != 0 {
		t.Errorf("the job.started-only subscription got a job.finished: %+v", ds)
	}
}

func TestSecretIsWriteOnly(t *testing.T) {
	d, _, _ := newDispatcher(t)
	ctx := context.Background()
	created, err := d.CreateWebhook(ctx, domain.WebhookInput{URL: "https://receiver.example/hook", Secret: specSecret})
	if err != nil || created.Secret != specSecret {
		t.Fatalf("create: %+v %v", created, err)
	}
	if b, _ := json.Marshal(created); !strings.Contains(string(b), specSecret) {
		t.Error("the create answer must carry the secret once")
	}
	list, _ := d.ListWebhooks(ctx)
	one, _ := d.GetWebhook(ctx, created.ID)
	for _, v := range []any{list, one, created.WebhookSubscription} {
		b, _ := json.Marshal(v)
		if strings.Contains(string(b), "MfKQ9r8") || strings.Contains(string(b), "secret") {
			t.Errorf("secret in %s", b)
		}
	}
	if list[0].Secret != "" || one.Secret != "" {
		t.Error("the admin's list or get returns the secret")
	}
}

func TestRetryBackoffAndGiveUp(t *testing.T) {
	rcv := newReceiver(t, http.StatusInternalServerError)
	d, s, c := newDispatcher(t)
	ctx := context.Background()
	w, err := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Emit(ctx, event(domain.EventJobSubmitted, nil, c.now())); err != nil {
		t.Fatal(err)
	}
	// 5s, 10s, 20s, ... doubling up to the 1h cap
	for i, want := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second} {
		done, wait := d.Deliver(ctx, w.ID, 1)
		if done || wait != want {
			t.Fatalf("try %d: done %v wait %v, want %v", i+1, done, wait, want)
		}
		c.add(wait)
	}
	if d.Backoff(20) != time.Hour || d.Backoff(1) != 5*time.Second {
		t.Errorf("backoff cap: %v %v", d.Backoff(20), d.Backoff(1))
	}
	ds, _ := d.WebhookDeliveries(ctx, w.ID, 10)
	if len(ds) != 4 || ds[0].StatusCode != 500 || ds[0].Error != "http_status_500" || ds[0].NextRetryAt == nil || !ds[0].NextRetryAt.Equal(c.now()) {
		t.Fatalf("attempts: %+v", ds)
	}
	for _, a := range ds {
		if strings.Contains(a.Error, "127.0.0.1") || strings.Contains(a.Error, "http://") {
			t.Errorf("an attempt names the receiver: %s", a.Error)
		}
	}
	// the wait never runs past MaxAge: the last try falls on it
	c.add(d.MaxAge - 76*time.Second)
	if done, wait := d.Deliver(ctx, w.ID, 1); done || wait != time.Second {
		t.Fatalf("near the end: done %v wait %v", done, wait)
	}
	c.add(time.Second)
	if done, _ := d.Deliver(ctx, w.ID, 1); !done {
		t.Fatal("an event past MaxAge is not given up")
	}
	if e, _ := s.GetWebhookEvent(ctx, w.ID, 1); e.Status != domain.WebhookFailed || e.Attempts != 6 {
		t.Errorf("given up: %+v", e)
	}
	if ds, _ := d.WebhookDeliveries(ctx, w.ID, 1); ds[0].NextRetryAt != nil {
		t.Errorf("the last attempt promises a retry: %+v", ds[0])
	}

	// a transport failure retries too, and its cause names no host. The client's kept-alive
	// connections are dropped first, so the next attempt dials and is refused, rather than
	// racing the server's close on a connection it already holds.
	d.http.CloseIdleConnections()
	rcv.srv.Close()
	if err := d.Emit(ctx, event(domain.EventJobSubmitted, nil, c.now())); err != nil {
		t.Fatal(err)
	}
	if done, wait := d.Deliver(ctx, w.ID, 2); done || wait != 5*time.Second {
		t.Fatalf("refused connection: done %v wait %v", done, wait)
	}
	if ds, _ := d.WebhookDeliveries(ctx, w.ID, 1); ds[0].Error != "connection_refused" {
		t.Errorf("transport failure cause: %q", ds[0].Error)
	}
}

func TestRetriesSurviveARestartThroughTheQueue(t *testing.T) {
	rcv := newReceiver(t, http.StatusServiceUnavailable, http.StatusOK)
	d, s, c := newDispatcher(t)
	ctx := context.Background()
	w, _ := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL})
	_ = d.Emit(ctx, event(domain.EventJobStarted, nil, c.now()))
	if n := d.Flush(ctx); n != 0 {
		t.Fatalf("a failed delivery finished its message: %d", n)
	}
	// a new dispatcher (a restarted daemon) finds the message: make it due now
	if _, err := s.DB().Exec(`update goqite set timeout = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 second') where queue = ?`, queueName); err != nil {
		t.Fatal(err)
	}
	d2 := New(s.DB(), s, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d2.Now = c.now
	if n := d2.Flush(ctx); n != 1 {
		t.Fatalf("the restarted dispatcher flushed %d", n)
	}
	reqs := rcv.requests()
	if len(reqs) != 2 || reqs[0].header.Get("webhook-id") != reqs[1].header.Get("webhook-id") || string(reqs[0].body) != string(reqs[1].body) {
		t.Fatalf("a retry must carry the same id and body: %d requests", len(reqs))
	}
	if e, _ := s.GetWebhookEvent(ctx, w.ID, 1); e.Status != domain.WebhookDelivered || e.Attempts != 2 {
		t.Errorf("event: %+v", e)
	}
}

func TestGoneDisablesAndRedirectsAreNotFollowed(t *testing.T) {
	rcv := newReceiver(t, http.StatusFound, http.StatusGone)
	d, _, c := newDispatcher(t)
	ctx := context.Background()
	w, _ := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL})
	_ = d.Emit(ctx, event(domain.EventJobStarted, nil, c.now()))
	if done, _ := d.Deliver(ctx, w.ID, 1); done {
		t.Fatal("a redirect counts as delivered")
	}
	if reqs := rcv.requests(); len(reqs) != 1 {
		t.Fatalf("the redirect was followed: %d requests", len(reqs))
	}
	if done, _ := d.Deliver(ctx, w.ID, 1); !done {
		t.Fatal("410 Gone must end the event")
	}
	got, _ := d.GetWebhook(ctx, w.ID)
	if !got.Disabled || !strings.Contains(got.DisabledReason, "410") {
		t.Fatalf("410 Gone must disable the subscription: %+v", got)
	}
	if err := d.Emit(ctx, event(domain.EventJobStarted, nil, c.now())); err != nil {
		t.Fatal(err)
	}
	d.Flush(ctx) // finishes the first event's queue message without sending it
	if n := len(rcv.requests()); n != 2 {
		t.Errorf("a disabled subscription still gets events: %d requests", n)
	}
	if _, err := d.ReplayWebhook(ctx, w.ID, ""); err == nil {
		t.Error("a disabled subscription accepts a replay")
	}
}

func TestReplayResendsInOrderAfterAnID(t *testing.T) {
	rcv := newReceiver(t, http.StatusOK)
	d, _, c := newDispatcher(t)
	ctx := context.Background()
	w, _ := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL})
	for range 4 {
		_ = d.Emit(ctx, event(domain.EventJobStepFinished, nil, c.now()))
	}
	d.Flush(ctx)
	if n := len(rcv.requests()); n != 4 {
		t.Fatalf("first deliveries: %d", n)
	}
	n, err := d.ReplayWebhook(ctx, w.ID, domain.WebhookEventID(w.ID, 2))
	if err != nil || n != 2 {
		t.Fatalf("replay: %d %v", n, err)
	}
	d.Flush(ctx)
	reqs := rcv.requests()[4:]
	if len(reqs) != 2 || reqs[0].header.Get("webhook-id") != domain.WebhookEventID(w.ID, 3) || reqs[1].header.Get("webhook-id") != domain.WebhookEventID(w.ID, 4) {
		t.Fatalf("replayed: %d requests", len(reqs))
	}
	ds, _ := d.WebhookDeliveries(ctx, w.ID, 1)
	if !ds[0].Replay {
		t.Error("a replayed attempt is not marked as one")
	}
	if n, err := d.ReplayWebhook(ctx, w.ID, domain.WebhookEventID(w.ID, 4)); err != nil || n != 0 {
		t.Errorf("replay after the newest: %d %v", n, err)
	}
	if _, err := d.ReplayWebhook(ctx, w.ID, "msg_someoneelse_000000000001"); err == nil {
		t.Error("an id of another subscription is accepted")
	}
}

func TestReplayStopsAtAFailureAndCarriesOn(t *testing.T) {
	rcv := newReceiver(t, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusBadGateway, http.StatusOK)
	d, s, c := newDispatcher(t)
	ctx := context.Background()
	w, _ := d.CreateWebhook(ctx, domain.WebhookInput{URL: rcv.srv.URL})
	for range 2 {
		_ = d.Emit(ctx, event(domain.EventJobFinished, nil, c.now()))
	}
	d.Flush(ctx) // 1 and 2 delivered
	if _, err := d.ReplayWebhook(ctx, w.ID, ""); err != nil {
		t.Fatal(err)
	}
	next, wait := d.replay(ctx, qmsg{Sub: w.ID, Replay: true, Upto: 2, Started: c.now()}, func() {})
	// 1 is sent again (200), 2 fails (502): the replay carries on after 1, in order
	if next == nil || next.After != 1 || wait != d.MinRetry {
		t.Fatalf("after a failure: %+v %v", next, wait)
	}
	if next, _ := d.replay(ctx, *next, func() {}); next != nil {
		t.Fatalf("the replay did not end: %+v", next)
	}
	if e, _ := s.GetWebhookEvent(ctx, w.ID, 2); e.Status != domain.WebhookDelivered {
		t.Errorf("a replay changed a delivered event: %+v", e)
	}
}

// A connection the receiver closed or reset under a request is named as such, whichever way
// the transport reports it; other failures keep their notify cause.
func TestCauseNamesAClosedConnection(t *testing.T) {
	op := func(o string, e error) error {
		return fmt.Errorf("Post %q: %w", "http://127.0.0.1:1/hook", &net.OpError{Op: o, Net: "tcp", Err: os.NewSyscallError(o, e)})
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("Post %q: %w", "http://127.0.0.1:1/hook", io.EOF), "connection_closed"},
		{fmt.Errorf("Post %q: %w", "http://127.0.0.1:1/hook", io.ErrUnexpectedEOF), "connection_closed"},
		{op("write", syscall.EPIPE), "connection_closed"},
		{op("read", syscall.ECONNRESET), "connection_closed"},
		{errors.New(`Post "http://127.0.0.1:1/hook": http: server closed idle connection`), "connection_closed"},
		{op("dial", syscall.ECONNREFUSED), "connection_refused"},
		{op("read", syscall.EINVAL), "network_error_read"},
		{context.DeadlineExceeded, "timeout"},
		{errors.New("something else"), "error"},
	} {
		if got := cause(c.err); got != c.want {
			t.Errorf("cause(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
