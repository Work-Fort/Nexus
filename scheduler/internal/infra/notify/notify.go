// Package notify holds the notification adapters: ntfy over HTTP, a file sink for tests and
// dry runs, and an outbox that queues posts in the database and delivers them in the
// background.
package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"maragu.dev/goqite"

	"nexus/internal/domain"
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

// NewNtfy returns a notifier for the ntfy server at base.
func NewNtfy(base string) *Ntfy {
	return &Ntfy{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second}}}
}

func (n *Ntfy) Notify(ctx context.Context, m domain.Notification) error {
	if !domain.ValidTopic(m.Topic) || m.Title == "" {
		return fmt.Errorf("notification refused: bad topic or empty title")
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
		return fmt.Errorf("ntfy post failed")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy post: status %d", resp.StatusCode)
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

// Discard drops every notification (no ntfy URL configured).
type Discard struct{}

func (Discard) Notify(context.Context, domain.Notification) error { return nil }

// Outbox queues notifications in the database (goqite) and delivers them in the background,
// so a slow or unreachable ntfy server never holds up the runner and posts survive a restart.
type Outbox struct {
	q    *goqite.Queue
	next domain.Notifier
	log  *slog.Logger
	wake chan struct{}
}

var _ domain.Notifier = (*Outbox)(nil)

// NewOutbox returns an outbox over db that delivers through next.
func NewOutbox(db *sql.DB, next domain.Notifier, log *slog.Logger) *Outbox {
	q := goqite.New(goqite.NewOpts{DB: db, Name: "notifications", MaxReceive: 5, Timeout: time.Minute})
	return &Outbox{q: q, next: next, log: log, wake: make(chan struct{}, 1)}
}

func (o *Outbox) Notify(ctx context.Context, m domain.Notification) error {
	b, err := json.Marshal(m)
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

// Flush delivers everything that is due. It reports how many posts were delivered.
func (o *Outbox) Flush(ctx context.Context) int {
	sent := 0
	for ctx.Err() == nil {
		msg, err := o.q.Receive(ctx)
		if err != nil || msg == nil {
			return sent
		}
		var m domain.Notification
		if err := json.Unmarshal(msg.Body, &m); err != nil {
			_ = o.q.Delete(ctx, msg.ID)
			continue
		}
		if err := o.next.Notify(ctx, m); err != nil {
			o.log.Warn("notification not delivered; it will be retried", "title", m.Title)
			return sent // retried after the queue's timeout, at most five times
		}
		_ = o.q.Delete(ctx, msg.ID)
		sent++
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
