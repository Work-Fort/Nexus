// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type recTarget struct {
	mu  sync.Mutex
	log []string
}

func (r *recTarget) add(s string) { r.mu.Lock(); r.log = append(r.log, s); r.mu.Unlock() }
func (r *recTarget) AuthorityUp() { r.add("up") }
func (r *recTarget) AuthorityDown(string) {
	r.add("down")
}
func (r *recTarget) Invalidate(ev *hivev1.AuthzInvalidationEvent) {
	r.add(fmt.Sprintf("%s:%d", ev.GetKind().String(), ev.GetSeq()))
}
func (r *recTarget) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.log...)
}

func TestInvalidationFeedResumesAndGaps(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	conn := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/authz/invalidations/stream" || r.Header.Get("Authorization") != "" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		conn++
		n := conn
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		switch n {
		case 1:
			fmt.Fprint(w, ": keepalive\n\n")
			fmt.Fprint(w, `data: {"epoch":"e1","kind":"AUTHZ_INVALIDATION_KIND_GAP","high_water_seq":"4"}`+"\n\n")
			fmt.Fprint(w, `data: {"epoch":"e1","seq":"5","kind":"AUTHZ_INVALIDATION_KIND_AGENT_ACCESS","agent_id":"agt_1"}`+"\n\n")
			// broken order: seq not higher
			fmt.Fprint(w, `data: {"epoch":"e1","seq":"5","kind":"AUTHZ_INVALIDATION_KIND_POLICY"}`+"\n\n")
			fl.Flush()
			<-r.Context().Done()
		default:
			// seq 6 skipped: no loss (skipped_number_is_no_loss), no GAP.
			fmt.Fprint(w, `data: {"epoch":"e1","seq":"7","kind":"AUTHZ_INVALIDATION_KIND_POLICY"}`+"\n\n")
			fl.Flush()
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	tgt := &recTarget{}
	f, err := NewInvalidationFeed(InvalidationFeedConfig{URL: srv.URL, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxBackoff: 10 * time.Millisecond}, tgt)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	eventually(t, func() bool { _, s := f.Position(); return s == 7 }, "resumed to seq 7")
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if queries[0] != "" || queries[1] != "after_seq=5&epoch=e1" {
		t.Fatalf("queries = %q", queries)
	}
	got := tgt.snapshot()
	want := []string{"up", "AUTHZ_INVALIDATION_KIND_GAP:0", "AUTHZ_INVALIDATION_KIND_AGENT_ACCESS:5", "AUTHZ_INVALIDATION_KIND_GAP:0", "down", "up", "AUTHZ_INVALIDATION_KIND_POLICY:7", "down"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("target calls = %v, want %v", got, want)
	}
}

func TestInvalidationFeedIdleIsLoss(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done() // never a keepalive
	}))
	defer srv.Close()
	tgt := &recTarget{}
	f, _ := NewInvalidationFeed(InvalidationFeedConfig{URL: srv.URL, IdleTimeout: 20 * time.Millisecond, MaxBackoff: time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, tgt)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	eventually(t, func() bool { s := tgt.snapshot(); return len(s) >= 2 && s[1] == "down" }, "idle stream taken as lost")
	cancel()
	<-done
}

func TestInvalidationFeedRefusedIsDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()
	tgt := &recTarget{}
	f, _ := NewInvalidationFeed(InvalidationFeedConfig{URL: srv.URL, MaxBackoff: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, tgt)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	eventually(t, func() bool { s := tgt.snapshot(); return len(s) >= 1 }, "down reported")
	cancel()
	<-done
	for _, s := range tgt.snapshot() {
		if s == "up" {
			t.Fatal("refused stream reported up")
		}
	}
}

func TestUnleaseDuringRecheck(t *testing.T) {
	gate := make(chan struct{})
	inFl := make(chan struct{}, 4)
	az := &gatedAuthz{allow: allowAll}
	e, _, id := feedEnv(t, az)
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	az.mu.Lock()
	az.gate, az.inFl = gate, inFl
	az.mu.Unlock()
	e.m.Invalidate(&hivev1.AuthzInvalidationEvent{Epoch: "e", Seq: 1, Kind: hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_POLICY})
	<-inFl
	if err := e.m.Unlease(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	close(gate)
	// A new lease while the stale check finishes is untouched by it.
	az.mu.Lock()
	az.gate = nil
	az.mu.Unlock()
	l2, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, Principal: "agent-1", Lessee: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if d, _ := e.m.Get(id); d.Lease == nil || d.Lease.LeaseID != l2.LeaseID || e.m.LeaseSuspended(l2.LeaseID) || l.LeaseID == l2.LeaseID {
		t.Fatalf("lease after concurrent stop: %+v", d.Lease)
	}
	_ = domain.ErrForbidden
}
