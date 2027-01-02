// Package notify holds the notification adapters: ntfy over HTTP, a file sink for tests and
// dry runs, and an outbox that queues posts in the database and delivers them in the
// background.
package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"maragu.dev/goqite"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// maxBody is the largest post body sent (ntfy turns larger ones into attachments).
const maxBody = 3800

func encode(n domain.Notification) []byte {
	b, err := json.Marshal(n.Body)
	if err != nil {
		b = []byte("{}")
	}
	if len(b) > maxBody {
		b = b[:maxBody]
	}
	return b
}

// Ntfy posts to an ntfy server. Every post has a title.
type Ntfy struct {
	base string
	http *http.Client
}

var _ domain.Notifier = (*Ntfy)(nil)

// NewNtfy returns a notifier for the ntfy server at base. The transport is the one the
// requests use; nil means the default.
func NewNtfy(base string, transport http.RoundTripper) *Ntfy {
	if transport == nil {
		transport = &http.Transport{MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second}
	}
	return &Ntfy{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 15 * time.Second, Transport: transport}}
}

// Cause says why a post failed in words that are safe to log and to show: the kind of
// failure and a status code, never the URL, the host name or an address.
func Cause(err error) string {
	var status *StatusError
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &status):
		return fmt.Sprintf("http_status_%d", status.Code)
	case errors.Is(err, ErrNotConfigured):
		return "not_configured"
	case errors.Is(err, errRefused):
		return "refused_bad_topic_or_title"
	case errors.As(err, &dns) || strings.Contains(err.Error(), "no such host") || strings.Contains(err.Error(), "not resolve"):
		return "name_not_resolved"
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case strings.Contains(err.Error(), "connection refused"):
		return "connection_refused"
	case strings.Contains(err.Error(), "no route to host") || strings.Contains(err.Error(), "network is unreachable"):
		return "host_unreachable"
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:"):
		return "tls_error"
	case errors.As(err, &op):
		return "network_error_" + op.Op
	}
	return "error"
}

// StatusError is an answer from the ntfy server that is not a success.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("ntfy post: status %d", e.Code) }

var errRefused = errors.New("notification refused: bad topic or empty title")

func (n *Ntfy) Notify(ctx context.Context, m domain.Notification) error {
	if !domain.ValidTopic(m.Topic) || m.Title == "" {
		return errRefused
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.base+"/"+m.Topic, bytes.NewReader(encode(m)))
	if err != nil {
		return err
	}
	req.Header.Set("Title", m.Title)
	req.Header.Set("Priority", strconv.Itoa(m.Priority))
	req.Header.Set("Tags", "bar_chart")
	resp, err := n.http.Do(req)
	if err != nil {
		return err // callers log Cause(err), never the error text: it names the host
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &StatusError{Code: resp.StatusCode}
	}
	return nil
}

// Sink appends each notification to a file as one JSON line, instead of posting it.
type Sink struct {
	mu   sync.Mutex
	path string
}

var _ domain.Notifier = (*Sink)(nil)

// NewSink returns a notifier that writes to path.
func NewSink(path string) *Sink { return &Sink{path: path} }

func (s *Sink) Notify(_ context.Context, m domain.Notification) error {
	line, err := json.Marshal(map[string]any{"topic": m.Topic, "title": m.Title, "priority": m.Priority, "body": string(encode(m))})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.Write(append(line, '\n'))
	return err
}

// stamped adds "machine": name to the body of every notification before it is delivered.
type stamped struct {
	next    domain.Notifier
	machine string
}

// Stamp returns a notifier that adds "machine": name to every body, then delivers through next.
func Stamp(next domain.Notifier, machine string) domain.Notifier {
	return stamped{next: next, machine: machine}
}

func (s stamped) Notify(ctx context.Context, m domain.Notification) error {
	b := make(map[string]any, len(m.Body)+1)
	for k, v := range m.Body {
		b[k] = v
	}
	b["machine"] = s.machine
	m.Body = b
	return s.next.Notify(ctx, m)
}

// Discard drops every notification (no ntfy URL configured).
type Discard struct{}

func (Discard) Notify(context.Context, domain.Notification) error { return nil }

// Outbox queues notifications in the database (goqite) and delivers them in the background,
// so a slow or unreachable ntfy server never holds up the runner and posts survive a restart.
// A post that cannot be delivered is kept and tried again, at growing intervals, until it
// is older than Keep.
type Outbox struct {
	db   *sql.DB
	q    *goqite.Queue
	next domain.Notifier
	log  *slog.Logger
	wake chan struct{}
	// Keep is how long an undelivered post is kept. MinRetry and MaxRetry bound the wait
	// between two tries of the same post.
	Keep, MinRetry, MaxRetry time.Duration

	// Observe, when set, is told the outcome of each try: delivered, failed (kept for
	// another try) or dropped (given up after Keep).
	Observe func(outcome string)

	mu        sync.Mutex
	lastCause string
}

func (o *Outbox) observe(outcome string) {
	if o.Observe != nil {
		o.Observe(outcome)
	}
}

var _ domain.Notifier = (*Outbox)(nil)

const queueName = "notifications"

// queued is a notification with the time it was queued.
type queued struct {
	domain.Notification
	QueuedAt time.Time `json:"queued_at"`
}

// NewOutbox returns an outbox over db that delivers through next. flavor is the database's
// goqite flavor when it is not SQLite.
func NewOutbox(db *sql.DB, next domain.Notifier, log *slog.Logger, flavor ...goqite.SQLFlavor) *Outbox {
	sqlFlavor := goqite.SQLFlavorSQLite
	if len(flavor) > 0 {
		sqlFlavor = flavor[0]
	}
	// the outbox decides when a post is given up (by age), not the queue (by count)
	q := goqite.New(goqite.NewOpts{DB: db, SQLFlavor: sqlFlavor, Name: queueName, MaxReceive: 1 << 30, Timeout: time.Minute})
	return &Outbox{db: db, q: q, next: next, log: log, wake: make(chan struct{}, 1),
		Keep: 72 * time.Hour, MinRetry: 30 * time.Second, MaxRetry: 15 * time.Minute}
}

func (o *Outbox) Notify(ctx context.Context, m domain.Notification) error {
	b, err := json.Marshal(queued{Notification: m, QueuedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	if err := o.q.Send(ctx, goqite.Message{Body: b}); err != nil {
		return fmt.Errorf("queue notification: %w", err)
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return nil
}

// Waiting reports how many posts are queued and not delivered, and the cause of the last
// failure ("" when the last try succeeded or nothing was tried).
func (o *Outbox) Waiting(ctx context.Context) (int, string) {
	var n int
	if err := o.db.QueryRowContext(ctx, `select count(*) from goqite where queue = '`+queueName+`'`).Scan(&n); err != nil {
		return 0, ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if n == 0 {
		return 0, ""
	}
	return n, o.lastCause
}

// Test posts m now, past the queue, and returns the outcome: nil, or an error whose Cause
// says why.
func (o *Outbox) Test(ctx context.Context, m domain.Notification) error {
	if _, none := o.next.(Discard); none {
		return ErrNotConfigured
	}
	return o.next.Notify(ctx, m)
}

// ErrNotConfigured: there is no ntfy URL, so nothing is posted.
var ErrNotConfigured = errors.New("no ntfy URL configured")

func (o *Outbox) setCause(c string) {
	o.mu.Lock()
	o.lastCause = c
	o.mu.Unlock()
}

// Flush delivers everything that is due. It reports how many posts were delivered. After a
// failure it stops: the post stays queued and becomes due again after a wait that grows
// with its age.
func (o *Outbox) Flush(ctx context.Context) int {
	sent := 0
	for ctx.Err() == nil {
		msg, err := o.q.Receive(ctx)
		if err != nil || msg == nil {
			return sent
		}
		var m queued
		if err := json.Unmarshal(msg.Body, &m); err != nil {
			_ = o.q.Delete(ctx, msg.ID)
			continue
		}
		if m.QueuedAt.IsZero() {
			m.QueuedAt = time.Now() // queued by an older version: its age is not known
		}
		err = o.next.Notify(ctx, m.Notification)
		if err == nil {
			_ = o.q.Delete(ctx, msg.ID)
			o.setCause("")
			o.observe("delivered")
			sent++
			continue
		}
		cause, age := Cause(err), time.Since(m.QueuedAt)
		o.setCause(cause)
		if age > o.Keep {
			o.log.Error("notification dropped: it could not be delivered for too long", "title", m.Title, "cause", cause, "age", age.Round(time.Minute).String())
			_ = o.q.Delete(ctx, msg.ID)
			o.observe("dropped")
			continue
		}
		o.observe("failed")
		wait := min(max(age/4, o.MinRetry), o.MaxRetry)
		_ = o.q.Extend(context.WithoutCancel(ctx), msg.ID, wait)
		o.log.Warn("notification not delivered; it is kept and will be tried again", "title", m.Title, "cause", cause, "retry_in", wait.Round(time.Second).String())
		return sent
	}
	return sent
}

// Run delivers queued notifications until ctx is cancelled: at once when one is queued, and
// every retry interval for posts that failed.
func (o *Outbox) Run(ctx context.Context, retry time.Duration) {
	t := time.NewTicker(retry)
	defer t.Stop()
	for {
		o.Flush(ctx)
		select {
		case <-ctx.Done():
			return
		case <-o.wake:
		case <-t.C:
		}
	}
}
