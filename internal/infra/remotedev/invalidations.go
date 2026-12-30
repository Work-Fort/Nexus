// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	"github.com/Work-Fort/Proto/wire"
)

// InvalidationTarget receives the feed's state; *Manager implements it.
type InvalidationTarget interface {
	AuthorityUp()
	AuthorityDown(reason string)
	Invalidate(ev *hivev1.AuthzInvalidationEvent)
}

// InvalidationFeedConfig configures the subscriber of Hive's authorization
// feed (GET <URL>/v1/authz/invalidations/stream).
type InvalidationFeedConfig struct {
	URL       string
	CAFile    string
	CertFile  string
	KeyFile   string
	TokenFile string
	// IdleTimeout: a stream that sent nothing (not even a keepalive) for
	// this long is lost. Default 45s.
	IdleTimeout time.Duration
	// MaxBackoff caps the reconnect delay. Default 30s.
	MaxBackoff time.Duration
	Log        *slog.Logger
}

// InvalidationFeed follows Hive's authorization feed. It pushes; nothing
// polls while nothing changes.
type InvalidationFeed struct {
	url       string
	tokenFile string
	client    *http.Client
	idle      time.Duration
	maxBack   time.Duration
	log       *slog.Logger
	target    InvalidationTarget

	mu    sync.Mutex
	epoch string
	seq   uint64
}

// NewInvalidationFeed returns a subscriber for cfg, or nil, nil when
// cfg.URL is empty.
func NewInvalidationFeed(cfg InvalidationFeedConfig, target InvalidationTarget) (*InvalidationFeed, error) {
	u := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if u == "" {
		return nil, nil
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("authz.hive_url %q: an http or https URL", cfg.URL)
	}
	tlsCfg, err := authzTLS(HiveAuthzConfig{CAFile: cfg.CAFile, CertFile: cfg.CertFile, KeyFile: cfg.KeyFile})
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	f := &InvalidationFeed{url: u + "/v1/authz/invalidations/stream", tokenFile: strings.TrimSpace(cfg.TokenFile),
		client: &http.Client{Transport: tr}, idle: cfg.IdleTimeout, maxBack: cfg.MaxBackoff, log: cfg.Log, target: target}
	if f.idle <= 0 {
		f.idle = 45 * time.Second
	}
	if f.maxBack <= 0 {
		f.maxBack = 30 * time.Second
	}
	if f.log == nil {
		f.log = slog.Default()
	}
	return f, nil
}

// Position is the epoch and seq the feed resumes from.
func (f *InvalidationFeed) Position() (string, uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.epoch, f.seq
}

// Run follows the feed until ctx ends, reconnecting with capped backoff.
func (f *InvalidationFeed) Run(ctx context.Context) {
	backoff := 250 * time.Millisecond
	for ctx.Err() == nil {
		connected, err := f.once(ctx)
		if ctx.Err() != nil {
			f.target.AuthorityDown("shutting down")
			return
		}
		f.target.AuthorityDown("authorization feed lost")
		f.log.Warn("authorization feed lost", "err", err)
		if connected {
			backoff = 250 * time.Millisecond
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff = min(backoff*2, f.maxBack)
	}
}

var errFeedOrder = errors.New("authorization feed broke its order")

// once runs one stream. connected reports whether it got past the headers.
func (f *InvalidationFeed) once(ctx context.Context) (connected bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	epoch, seq := f.Position()
	q := url.Values{}
	if epoch != "" {
		q.Set("epoch", epoch)
		q.Set("after_seq", strconv.FormatUint(seq, 10))
	}
	u := f.url
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if f.tokenFile != "" {
		tok, err := os.ReadFile(f.tokenFile)
		if err != nil {
			return false, fmt.Errorf("read token file: %w", err)
		}
		if t := strings.TrimSpace(string(tok)); t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return false, fmt.Errorf("authorization feed answered %d", resp.StatusCode)
	}
	// Idle watchdog: a stream that sends nothing for f.idle is lost.
	activity := make(chan struct{}, 1)
	go func() {
		t := time.NewTimer(f.idle)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-activity:
				// Go 1.23+ timers: Reset needs no drain.
				t.Reset(f.idle)
			case <-t.C:
				cancel()
				return
			}
		}
	}()
	// The stream is open: recheck now, so a change during the recheck is
	// either in its answer or in the stream.
	f.target.AuthorityUp()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4<<10), 1<<20)
	var data strings.Builder
	for sc.Scan() {
		select {
		case activity <- struct{}{}:
		default:
		}
		line := sc.Text()
		switch {
		case line == "":
			if data.Len() > 0 {
				if err := f.handle(data.String()); err != nil {
					return true, err
				}
				data.Reset()
			}
		case strings.HasPrefix(line, ":"):
			// keepalive comment
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if err := sc.Err(); err != nil {
		return true, err
	}
	return true, io.ErrUnexpectedEOF
}

// handle applies one event. Broken order is an error: the caller suspends
// and reconnects.
func (f *InvalidationFeed) handle(data string) error {
	var ev hivev1.AuthzInvalidationEvent
	if err := wire.Unmarshal([]byte(data), &ev); err != nil {
		return fmt.Errorf("authorization feed event: %w", err)
	}
	if ev.GetEpoch() == "" {
		return fmt.Errorf("%w: event without an epoch", errFeedOrder)
	}
	f.mu.Lock()
	if ev.GetKind() == hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_GAP {
		f.epoch, f.seq = ev.GetEpoch(), ev.GetHighWaterSeq()
		f.mu.Unlock()
		f.log.Info("authorization feed gap: rechecking every lease", "high_water_seq", ev.GetHighWaterSeq())
		f.target.Invalidate(&ev)
		return nil
	}
	// Broken order: another epoch without a GAP, or a seq that is not
	// higher. A skipped seq alone is no loss (authz_invalidation.proto).
	if prevEpoch, prevSeq := f.epoch, f.seq; ev.GetEpoch() != prevEpoch || ev.GetSeq() <= prevSeq {
		f.mu.Unlock()
		// Recheck everything, then reconnect from the last good position.
		f.target.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: ev.GetEpoch(), Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_GAP})
		return fmt.Errorf("%w: epoch %q seq %d after epoch %q seq %d", errFeedOrder, ev.GetEpoch(), ev.GetSeq(), prevEpoch, prevSeq)
	}
	f.epoch, f.seq = ev.GetEpoch(), ev.GetSeq()
	f.mu.Unlock()
	f.target.Invalidate(&ev)
	return nil
}
