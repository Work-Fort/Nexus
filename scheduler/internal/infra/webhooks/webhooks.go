// SPDX-License-Identifier: Apache-2.0

// Package webhooks pushes job events to subscribed receivers with Standard Webhooks
// (https://www.standardwebhooks.com): each event is stored with its exact body, queued in the
// database (goqite) and delivered in the background, at least once, with retries at growing
// intervals for up to MaxAge, across daemon restarts.
package webhooks

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Work-Fort/Proto/wire"
	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
	"maragu.dev/goqite"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/notify"
)

// Store is the storage the dispatcher needs (the SQLite store implements it).
type Store interface {
	CreateWebhook(ctx context.Context, w domain.WebhookSubscription) error
	// ListWebhooks and GetWebhook return the secret too.
	ListWebhooks(ctx context.Context) ([]domain.WebhookSubscription, error)
	GetWebhook(ctx context.Context, id string) (domain.WebhookSubscription, error)
	DeleteWebhook(ctx context.Context, id string) error
	DisableWebhook(ctx context.Context, id, reason string) error
	AppendWebhookEvent(ctx context.Context, subID, typ string, body []byte, at time.Time, enqueue func(*sql.Tx, domain.WebhookEventRecord) error) (domain.WebhookEventRecord, error)
	GetWebhookEvent(ctx context.Context, subID string, seq int64) (domain.WebhookEventRecord, error)
	WebhookEventsAfter(ctx context.Context, subID string, after, upto int64, limit int) ([]domain.WebhookEventRecord, error)
	LastWebhookSeq(ctx context.Context, subID string) (int64, error)
	MarkWebhookEvent(ctx context.Context, subID string, seq int64, status string, at time.Time) error
	AddWebhookDelivery(ctx context.Context, subID string, seq int64, d domain.WebhookDelivery) error
	WebhookDeliveries(ctx context.Context, subID string, limit int) ([]domain.WebhookDelivery, error)
	PruneWebhookEvents(ctx context.Context, before time.Time) (int, error)
}

const queueName = "webhooks"

// RequestTimeout bounds one delivery request.
const RequestTimeout = 10 * time.Second

// replayBatch is how many events one replay message sends before it queues its continuation.
const replayBatch = 100

// Dispatcher queues job events for the subscriptions that want them and delivers them.
type Dispatcher struct {
	store Store
	q     *goqite.Queue
	http  *http.Client
	log   *slog.Logger
	wake  chan struct{}

	// Now is the clock (tests set a fake one). MaxAge: an event that could not be delivered
	// for this long is given up. MinRetry and MaxRetry bound the wait between two tries.
	// Retention: how long sent events are kept for replay (and attempts for the list).
	Now                func() time.Time
	MaxAge             time.Duration
	MinRetry, MaxRetry time.Duration
	Retention          time.Duration
	PruneEvery         time.Duration
	// Observe, when set, is told the outcome of each try: delivered, failed (tried again
	// later), gone (410: the subscription is disabled) or dropped (given up).
	Observe func(outcome string)

	pruneMu   sync.Mutex
	lastPrune time.Time
	flushMu   sync.Mutex
}

var (
	_ domain.JobEventSink = (*Dispatcher)(nil)
	_ domain.WebhookAdmin = (*Dispatcher)(nil)
)

// New returns a dispatcher over the store and the database the store lives in (the queue
// goes there too). transport is the HTTP transport of the deliveries; nil is a default one.
// flavor is the database's goqite flavor when it is not SQLite.
func New(db *sql.DB, store Store, transport http.RoundTripper, log *slog.Logger, flavor ...goqite.SQLFlavor) *Dispatcher {
	sqlFlavor := goqite.SQLFlavorSQLite
	if len(flavor) > 0 {
		sqlFlavor = flavor[0]
	}
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.MaxIdleConnsPerHost = 2
		transport = t
	}
	client := &http.Client{
		Timeout:   RequestTimeout,
		Transport: transport,
		// a redirect is an answer, not a delivery: it is not followed
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// the dispatcher decides when an event is given up (by age), not the queue (by count)
	q := goqite.New(goqite.NewOpts{DB: db, SQLFlavor: sqlFlavor, Name: queueName, MaxReceive: 1 << 30, Timeout: 6 * RequestTimeout})
	return &Dispatcher{store: store, q: q, http: client, log: log, wake: make(chan struct{}, 1), Now: time.Now,
		MaxAge: 24 * time.Hour, MinRetry: 5 * time.Second, MaxRetry: time.Hour, Retention: 7 * 24 * time.Hour, PruneEvery: time.Hour}
}

func (d *Dispatcher) now() time.Time { return d.Now().UTC() }

func (d *Dispatcher) observe(outcome string) {
	if d.Observe != nil {
		d.Observe(outcome)
	}
}

// Backoff is the wait after the attempt-th failed try: MinRetry doubled each time, at most
// MaxRetry.
func (d *Dispatcher) Backoff(attempt int) time.Duration {
	wait := d.MinRetry
	for i := 1; i < attempt && wait < d.MaxRetry; i++ {
		wait *= 2
	}
	return min(wait, d.MaxRetry)
}

// qmsg is a queue message: deliver the event Seq of Sub, or (Replay) send again the events
// after After up to Upto, in order.
type qmsg struct {
	Sub      string    `json:"sub"`
	Seq      int64     `json:"seq,omitempty"`
	Replay   bool      `json:"replay,omitempty"`
	After    int64     `json:"after,omitempty"`
	Upto     int64     `json:"upto,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Attempts int       `json:"attempts,omitempty"`
}

func (d *Dispatcher) send(ctx context.Context, tx *sql.Tx, m qmsg, delay time.Duration) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if tx != nil {
		return d.q.SendTx(ctx, tx, goqite.Message{Body: b, Delay: delay})
	}
	return d.q.Send(ctx, goqite.Message{Body: b, Delay: delay})
}

func (d *Dispatcher) poke() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Envelope builds the Standard Webhooks body of an event: type, timestamp and data, the data
// being the event's workfort.nexus.v1 message as snake_case ProtoJSON.
func Envelope(ev domain.JobEvent) ([]byte, error) {
	msg, err := Message(ev.Payload)
	if err != nil {
		return nil, err
	}
	return wire.MarshalStandardWebhook(ev.Type, ev.At, msg)
}

// Emit stores the event for every enabled subscription that wants it and queues its delivery.
func (d *Dispatcher) Emit(ctx context.Context, ev domain.JobEvent) error {
	subs, err := d.store.ListWebhooks(ctx)
	if err != nil {
		return err
	}
	var body []byte
	queued := 0
	for _, w := range subs {
		if !w.Wants(ev.Type, ev.Labels) {
			continue
		}
		if body == nil {
			if body, err = Envelope(ev); err != nil {
				return fmt.Errorf("encode %s event: %w", ev.Type, err)
			}
		}
		_, err := d.store.AppendWebhookEvent(ctx, w.ID, ev.Type, body, ev.At, func(tx *sql.Tx, rec domain.WebhookEventRecord) error {
			return d.send(ctx, tx, qmsg{Sub: rec.SubscriptionID, Seq: rec.Seq}, 0)
		})
		if errors.Is(err, domain.ErrNotFound) {
			continue // deleted or disabled meanwhile
		}
		if err != nil {
			return err
		}
		queued++
	}
	if queued > 0 {
		d.poke()
	}
	return nil
}

// outcome of one try.
type outcome int

const (
	delivered outcome = iota
	retry             // failed; try again later
	gone              // the receiver answered 410 Gone: the subscription is disabled
	dropped           // nothing to send (the subscription or the event is gone), or given up
)

// post sends one event once and records the attempt.
func (d *Dispatcher) post(ctx context.Context, w domain.WebhookSubscription, ev domain.WebhookEventRecord, replay bool, nextRetry func() *time.Time) (outcome, error) {
	now := d.now()
	att := domain.WebhookDelivery{WebhookID: ev.WebhookID, Type: ev.Type, AttemptedAt: now, Replay: replay}
	code, err := d.request(ctx, w, ev, now)
	att.StatusCode = code
	var out outcome
	switch {
	case err != nil:
		att.Error, out = cause(err), retry
	case code >= 200 && code < 300:
		out = delivered
	case code == http.StatusGone:
		att.Error, out = "http_status_410", gone
	default:
		att.Error, out = "http_status_"+strconv.Itoa(code), retry
	}
	if out == retry && nextRetry != nil {
		att.NextRetryAt = nextRetry()
	}
	if rerr := d.store.AddWebhookDelivery(context.WithoutCancel(ctx), w.ID, ev.Seq, att); rerr != nil {
		d.log.Warn("webhook delivery not recorded", "webhook", w.ID, "error", rerr)
	}
	if out == gone {
		if derr := d.store.DisableWebhook(context.WithoutCancel(ctx), w.ID, "the receiver answered 410 Gone at "+now.Format(time.RFC3339)); derr != nil {
			d.log.Warn("webhook not disabled", "webhook", w.ID, "error", derr)
		}
		d.log.Warn("webhook disabled: its receiver answered 410 Gone", "webhook", w.ID)
	}
	return out, nil
}

// request makes the signed POST and returns the status code. The error never names the URL:
// log Cause(err).
func (d *Dispatcher) request(ctx context.Context, w domain.WebhookSubscription, ev domain.WebhookEventRecord, now time.Time) (int, error) {
	signer, err := standardwebhooks.NewWebhook(w.Secret)
	if err != nil {
		return 0, fmt.Errorf("bad secret: %w", err)
	}
	sig, err := signer.Sign(ev.WebhookID, now, ev.Body)
	if err != nil {
		return 0, err
	}
	rctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, w.URL, bytes.NewReader(ev.Body))
	if err != nil {
		return 0, errors.New("bad url")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nexus-webhooks")
	req.Header.Set(standardwebhooks.HeaderWebhookID, ev.WebhookID)
	req.Header.Set(standardwebhooks.HeaderWebhookTimestamp, strconv.FormatInt(now.Unix(), 10))
	req.Header.Set(standardwebhooks.HeaderWebhookSignature, sig)
	resp, err := d.http.Do(req)
	if err != nil {
		var uerr interface{ Unwrap() error }
		if errors.As(err, &uerr) && uerr.Unwrap() != nil {
			return 0, uerr.Unwrap() // drop the url.Error wrapper: it holds the URL
		}
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// Deliver tries the event seq of subscription subID once. It reports whether the queue
// message is done with, and when to try again when it is not.
func (d *Dispatcher) Deliver(ctx context.Context, subID string, seq int64) (done bool, wait time.Duration) {
	w, err := d.store.GetWebhook(ctx, subID)
	if errors.Is(err, domain.ErrNotFound) {
		return true, 0
	}
	if err != nil {
		return false, d.MinRetry
	}
	ev, err := d.store.GetWebhookEvent(ctx, subID, seq)
	if errors.Is(err, domain.ErrNotFound) {
		return true, 0
	}
	if err != nil {
		return false, d.MinRetry
	}
	if ev.Status != domain.WebhookPending {
		return true, 0
	}
	if w.Disabled {
		_ = d.store.MarkWebhookEvent(ctx, subID, seq, domain.WebhookFailed, d.now())
		d.observe("dropped")
		return true, 0
	}
	now := d.now()
	attempt := ev.Attempts + 1
	giveUp := now.Sub(ev.CreatedAt) >= d.MaxAge
	if !giveUp {
		wait = d.Backoff(attempt)
		if left := ev.CreatedAt.Add(d.MaxAge).Sub(now); wait > left {
			wait = max(left, time.Second) // the last try falls at MaxAge
		}
	}
	out, _ := d.post(ctx, w, ev, false, func() *time.Time {
		if giveUp {
			return nil
		}
		t := now.Add(wait)
		return &t
	})
	switch out {
	case delivered:
		_ = d.store.MarkWebhookEvent(ctx, subID, seq, domain.WebhookDelivered, d.now())
		d.observe("delivered")
		return true, 0
	case gone:
		_ = d.store.MarkWebhookEvent(ctx, subID, seq, domain.WebhookFailed, d.now())
		d.observe("gone")
		return true, 0
	}
	if giveUp {
		_ = d.store.MarkWebhookEvent(ctx, subID, seq, domain.WebhookFailed, d.now())
		d.log.Error("webhook event dropped: it could not be delivered for too long", "webhook", subID, "event", ev.WebhookID, "type", ev.Type)
		d.observe("dropped")
		return true, 0
	}
	_ = d.store.MarkWebhookEvent(ctx, subID, seq, domain.WebhookPending, d.now())
	d.log.Warn("webhook event not delivered; it is kept and will be tried again", "webhook", subID, "event", ev.WebhookID, "retry_in", wait.String())
	d.observe("failed")
	return false, wait
}

// replay sends the events of a replay message in order. It returns the message that has to
// carry on (nil when the replay is over) and the delay before it.
func (d *Dispatcher) replay(ctx context.Context, m qmsg, keepAlive func()) (*qmsg, time.Duration) {
	w, err := d.store.GetWebhook(ctx, m.Sub)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, 0
	}
	if err != nil {
		return &m, d.MinRetry
	}
	if w.Disabled {
		return nil, 0
	}
	evs, err := d.store.WebhookEventsAfter(ctx, m.Sub, m.After, m.Upto, replayBatch)
	if err != nil {
		return &m, d.MinRetry
	}
	for _, ev := range evs {
		if ctx.Err() != nil {
			return &m, 0
		}
		keepAlive()
		next := m
		next.Attempts++
		wait := d.Backoff(next.Attempts)
		giveUp := d.now().Sub(m.Started) >= d.MaxAge
		out, _ := d.post(ctx, w, ev, true, func() *time.Time {
			if giveUp {
				return nil
			}
			t := d.now().Add(wait)
			return &t
		})
		switch out {
		case delivered:
			if ev.Status == domain.WebhookPending {
				_ = d.store.MarkWebhookEvent(ctx, m.Sub, ev.Seq, domain.WebhookDelivered, d.now())
			}
			m.After, m.Attempts = ev.Seq, 0
			d.observe("delivered")
			continue
		case gone:
			d.observe("gone")
			return nil, 0
		}
		if giveUp {
			d.log.Error("webhook replay given up: its receiver did not take it for too long", "webhook", m.Sub)
			d.observe("dropped")
			return nil, 0
		}
		d.observe("failed")
		return &next, wait
	}
	if len(evs) == replayBatch {
		return &m, 0 // more to send
	}
	return nil, 0
}

// Flush delivers everything that is due and reports how many queue messages it finished.
func (d *Dispatcher) Flush(ctx context.Context) int {
	d.flushMu.Lock()
	defer d.flushMu.Unlock()
	n := 0
	for ctx.Err() == nil {
		msg, err := d.q.Receive(ctx)
		if err != nil || msg == nil {
			return n
		}
		var m qmsg
		if err := json.Unmarshal(msg.Body, &m); err != nil || m.Sub == "" {
			_ = d.q.Delete(ctx, msg.ID)
			continue
		}
		if m.Replay {
			next, delay := d.replay(ctx, m, func() { _ = d.q.Extend(context.WithoutCancel(ctx), msg.ID, 6*RequestTimeout) })
			if next != nil {
				if err := d.send(context.WithoutCancel(ctx), nil, *next, delay); err != nil {
					_ = d.q.Extend(context.WithoutCancel(ctx), msg.ID, d.MinRetry) // keep this one instead
					continue
				}
			}
			_ = d.q.Delete(context.WithoutCancel(ctx), msg.ID)
			n++
			continue
		}
		done, wait := d.Deliver(ctx, m.Sub, m.Seq)
		if done {
			_ = d.q.Delete(context.WithoutCancel(ctx), msg.ID)
			n++
			continue
		}
		_ = d.q.Extend(context.WithoutCancel(ctx), msg.ID, wait)
	}
	return n
}

// Prune removes the sent events and the attempts older than Retention.
func (d *Dispatcher) Prune(ctx context.Context) {
	if d.Retention <= 0 {
		return
	}
	if n, err := d.store.PruneWebhookEvents(ctx, d.now().Add(-d.Retention)); err != nil {
		d.log.Warn("webhook events not pruned", "error", err)
	} else if n > 0 {
		d.log.Info("webhook events pruned", "events", n)
	}
}

// Run delivers queued events until ctx is cancelled: at once when one is queued, and every
// poll interval for retries. It prunes old events every PruneEvery.
func (d *Dispatcher) Run(ctx context.Context, poll time.Duration) {
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		d.Flush(ctx)
		d.pruneMu.Lock()
		if d.now().Sub(d.lastPrune) >= d.PruneEvery {
			d.lastPrune = d.now()
			d.pruneMu.Unlock()
			d.Prune(ctx)
		} else {
			d.pruneMu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-t.C:
		}
	}
}

// NewSecret returns a new Standard Webhooks secret: whsec_ and the base64 of 32 random bytes.
func NewSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return domain.WebhookSecretPrefix + base64.StdEncoding.EncodeToString(b), nil
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "wh_" + hex.EncodeToString(b), nil
}

// CreateWebhook validates and stores a subscription; the answer carries its secret, this once.
func (d *Dispatcher) CreateWebhook(ctx context.Context, in domain.WebhookInput) (domain.CreatedWebhook, error) {
	in.URL = strings.TrimSpace(in.URL)
	sels, problems := domain.ValidateWebhookInput(in)
	if len(problems) > 0 {
		return domain.CreatedWebhook{}, &domain.ValidationError{Problems: problems}
	}
	secret := in.Secret
	if secret == "" {
		var err error
		if secret, err = NewSecret(); err != nil {
			return domain.CreatedWebhook{}, err
		}
	}
	id, err := newID()
	if err != nil {
		return domain.CreatedWebhook{}, err
	}
	events := in.Events
	if events == nil {
		events = []string{}
	}
	if sels == nil {
		sels = []domain.LabelSelector{}
	}
	w := domain.WebhookSubscription{ID: id, URL: in.URL, Secret: secret, LabelFilter: sels, Events: events, CreatedAt: d.now(), Owner: in.Owner}
	if err := d.store.CreateWebhook(ctx, w); err != nil {
		return domain.CreatedWebhook{}, err
	}
	d.log.Info("webhook subscription created", "webhook", id, "events", len(events), "label_filter", len(sels), "owner", in.Owner)
	return domain.CreatedWebhook{WebhookSubscription: w, Secret: secret}, nil
}

// ListWebhooks returns every subscription, without secrets.
func (d *Dispatcher) ListWebhooks(ctx context.Context) ([]domain.WebhookSubscription, error) {
	subs, err := d.store.ListWebhooks(ctx)
	for i := range subs {
		subs[i].Secret = ""
	}
	return subs, err
}

// GetWebhook returns one subscription, without its secret.
func (d *Dispatcher) GetWebhook(ctx context.Context, id string) (domain.WebhookSubscription, error) {
	w, err := d.store.GetWebhook(ctx, id)
	w.Secret = ""
	return w, err
}

// DeleteWebhook removes a subscription with its events and attempts; queued deliveries of it
// are dropped when they come up.
func (d *Dispatcher) DeleteWebhook(ctx context.Context, id string) error {
	if err := d.store.DeleteWebhook(ctx, id); err != nil {
		return err
	}
	d.log.Info("webhook subscription deleted", "webhook", id)
	return nil
}

// ReplayWebhook queues the retained events after the event id after (up to the newest now)
// to be sent again in order, and reports how many there are.
func (d *Dispatcher) ReplayWebhook(ctx context.Context, id, after string) (int, error) {
	w, err := d.store.GetWebhook(ctx, id)
	if err != nil {
		return 0, err
	}
	if w.Disabled {
		return 0, &domain.ValidationError{Problems: []string{"the subscription is disabled: " + w.DisabledReason}}
	}
	seq := int64(0)
	if after != "" {
		if seq, err = domain.WebhookEventSeq(id, after); err != nil {
			return 0, err
		}
	}
	upto, err := d.store.LastWebhookSeq(ctx, id)
	if err != nil {
		return 0, err
	}
	n := 0
	for from := seq; ; {
		evs, err := d.store.WebhookEventsAfter(ctx, id, from, upto, 1000)
		if err != nil {
			return 0, err
		}
		n += len(evs)
		if len(evs) < 1000 {
			break
		}
		from = evs[len(evs)-1].Seq
	}
	if n == 0 {
		return 0, nil
	}
	if err := d.send(ctx, nil, qmsg{Sub: id, Replay: true, After: seq, Upto: upto, Started: d.now()}, 0); err != nil {
		return 0, err
	}
	d.poke()
	d.log.Info("webhook replay queued", "webhook", id, "events", n)
	return n, nil
}

// WebhookDeliveries returns the newest delivery attempts of a subscription.
func (d *Dispatcher) WebhookDeliveries(ctx context.Context, id string, limit int) ([]domain.WebhookDelivery, error) {
	if _, err := d.store.GetWebhook(ctx, id); err != nil {
		return nil, err
	}
	return d.store.WebhookDeliveries(ctx, id, limit)
}

// cause names a failed request's error without the URL: the notify causes, plus a connection
// the receiver closed under the request (EOF, reset, broken pipe, a closed idle connection),
// which on a kept-alive connection shows as a read or a write that failed.
func cause(err error) string {
	c := notify.Cause(err)
	if (c == "error" || strings.HasPrefix(c, "network_error_")) && connectionClosed(err) {
		return "connection_closed"
	}
	return c
}

// connectionClosed says whether err is the other end closing or resetting the connection.
func connectionClosed(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	m := err.Error()
	return strings.Contains(m, "connection reset") || strings.Contains(m, "broken pipe") ||
		strings.Contains(m, "server closed idle connection") || strings.Contains(m, "use of closed network connection")
}
