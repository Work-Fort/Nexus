// SPDX-License-Identifier: Apache-2.0
package transport

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndpointPoolFailoverAndRecovery(t *testing.T) {
	var fallbackHits atomic.Int32
	fbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer fbSrv.Close()

	// Closed test server gives immediate connection refused without DNS latency.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	pool := NewEndpointPool(
		map[string][]string{"perm-1": {deadURL, fbSrv.URL}},
		WithProbeTimeout(100*time.Millisecond),
		WithDegradeCooldown(time.Second),
	)

	resp, chosen, err := pool.Do(context.Background(), http.DefaultClient, "perm-1", http.MethodPost, "/ping", []byte("hello"), "application/json")
	if err != nil {
		t.Fatalf("Do failover: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if chosen != fbSrv.URL || string(got) != "hello" {
		t.Fatalf("chosen=%q body=%q, want %q / %q", chosen, string(got), fbSrv.URL, "hello")
	}
	if fallbackHits.Load() != 1 {
		t.Fatalf("fallbackHits = %d, want 1", fallbackHits.Load())
	}

	// Subsequent call during cooldown puts fallback first without waiting on primary.
	urls := pool.URLs("perm-1")
	if len(urls) != 2 || urls[0] != fbSrv.URL {
		t.Fatalf("URLs during degrade = %v, want [%s %s]", urls, fbSrv.URL, deadURL)
	}
}

func TestEndpointPoolForceFallbackSkipsPrimary(t *testing.T) {
	var primaryHits, fallbackHits atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer primarySrv.Close()

	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer fallbackSrv.Close()

	pool := NewEndpointPool(map[string][]string{
		"perm-1": {primarySrv.URL, fallbackSrv.URL},
	})

	pool.ForceFallback(true)
	resp, chosen, err := pool.Do(context.Background(), http.DefaultClient, "perm-1", http.MethodGet, "/v1/health", nil, "")
	if err != nil {
		t.Fatalf("Do forced fallback: %v", err)
	}
	_ = resp.Body.Close()
	if chosen != fallbackSrv.URL || primaryHits.Load() != 0 || fallbackHits.Load() != 1 {
		t.Fatalf("chosen=%q primaryHits=%d fallbackHits=%d", chosen, primaryHits.Load(), fallbackHits.Load())
	}

	pool.ForceFallback(false)
	resp, chosen, err = pool.Do(context.Background(), http.DefaultClient, "perm-1", http.MethodGet, "/v1/health", nil, "")
	if err != nil {
		t.Fatalf("Do restored primary: %v", err)
	}
	_ = resp.Body.Close()
	if chosen != primarySrv.URL || primaryHits.Load() != 1 {
		t.Fatalf("chosen=%q primaryHits=%d, want primary restored", chosen, primaryHits.Load())
	}
}

func TestLinkMonitorUndockAndRedock(t *testing.T) {
	pool := NewEndpointPool(map[string][]string{
		"perm-1": {"http://192.0.2.10:8377", "http://100.64.0.10:8377"},
	})

	var carrier atomic.Bool
	carrier.Store(true)

	downCh := make(chan struct{}, 2)
	upCh := make(chan struct{}, 2)

	mon := NewLinkMonitor(pool, LinkMonitorConfig{
		Interface: "usb0",
		CheckFunc: func(string) (bool, error) {
			return carrier.Load(), nil
		},
		OnDown: func(context.Context) {
			downCh <- struct{}{}
		},
		OnUp: func(context.Context) {
			upCh <- struct{}{}
		},
	})

	ctx := context.Background()
	// Baseline: link up -> primary mode, no transition callbacks yet.
	mon.Step(ctx)
	if pool.ForcedFallback() {
		t.Fatal("expected primary mode when carrier starts up")
	}

	// Simulate undock -> carrier drops.
	carrier.Store(false)
	mon.Step(ctx)
	if !pool.ForcedFallback() {
		t.Fatal("expected ForcedFallback(true) on carrier down")
	}
	select {
	case <-downCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for OnDown callback")
	}

	// Simulate re-dock -> carrier returns.
	carrier.Store(true)
	mon.Step(ctx)
	if pool.ForcedFallback() {
		t.Fatal("expected ForcedFallback(false) on carrier recovery")
	}
	select {
	case <-upCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for OnUp callback")
	}

	// Manual mode override pins fallback even while carrier is up.
	st, err := mon.SetManualMode("fallback")
	if err != nil || !st.ForcedFallback || st.Mode != "fallback" {
		t.Fatalf("SetManualMode(fallback) = %+v, %v", st, err)
	}
	st, err = mon.SetManualMode("auto")
	if err != nil || st.ForcedFallback || st.Mode != "primary" {
		t.Fatalf("SetManualMode(auto) = %+v, %v", st, err)
	}
}
