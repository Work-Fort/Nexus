// SPDX-License-Identifier: Apache-2.0
package transport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// manualProbe replaces the pool's timer so a test fires the probe itself.
type manualProbe struct {
	mu   sync.Mutex
	fire []func()
}

func (m *manualProbe) afterFunc(_ time.Duration, f func()) func() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fire = append(m.fire, f)
	return func() bool { return true }
}

// fireAll fires every probe started so far, as if its timeout had passed.
func (m *manualProbe) fireAll() {
	m.mu.Lock()
	fs := append([]func(){}, m.fire...)
	m.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

// zeroReader yields n zero bytes, without holding them, and calls onRead
// after its first read.
type zeroReader struct {
	n, sent int64
	onRead  func()
	once    sync.Once
}

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.sent >= z.n {
		return 0, io.EOF
	}
	if z.onRead != nil && z.sent > 0 {
		z.once.Do(z.onRead)
	}
	k := min(int64(len(p)), z.n-z.sent, 32<<10)
	clear(p[:k])
	z.sent += k
	return int(k), nil
}

// countingServer answers with the number of body bytes it read.
func countingServer(hits *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(strconv.FormatInt(n, 10)))
	}))
}

// An upload that has started is not under the probe timeout: the probe
// passing midway does not cut it.
func TestDoOnceUploadOutlivesProbe(t *testing.T) {
	var primaryHits, fallbackHits atomic.Int32
	primary, fallback := countingServer(&primaryHits), countingServer(&fallbackHits)
	defer primary.Close()
	defer fallback.Close()

	probe := &manualProbe{}
	pool := NewEndpointPool(map[string][]string{"peer": {primary.URL, fallback.URL}}, WithProbeTimeout(time.Millisecond))
	pool.afterFunc = probe.afterFunc

	body := &zeroReader{n: 1 << 20, onRead: probe.fireAll}
	resp, chosen, err := pool.DoOnce(context.Background(), http.DefaultClient, "peer", http.MethodPost, "/up", body, "application/zstd")
	if err != nil {
		t.Fatalf("DoOnce: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if chosen != primary.URL || string(got) != strconv.Itoa(1<<20) {
		t.Fatalf("chosen %s, server read %s bytes; want the primary and the whole body", chosen, got)
	}
	if fallbackHits.Load() != 0 {
		t.Fatalf("fallback got %d requests, want 0", fallbackHits.Load())
	}
}

// A primary that doesn't take the body within the probe timeout is left for
// the fallback, which gets the whole, untouched body.
func TestDoOnceFailsOverBeforeUploadStarts(t *testing.T) {
	var fallbackHits atomic.Int32
	fallback := countingServer(&fallbackHits)
	defer fallback.Close()

	probe := &manualProbe{}
	dialing := make(chan struct{}, 1)
	// The primary's address never answers a dial; the dial waits until the
	// request is cancelled.
	const primaryURL = "http://primary.invalid:1"
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "primary.invalid:1" {
				dialing <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	go func() {
		<-dialing
		probe.fireAll()
	}()

	pool := NewEndpointPool(map[string][]string{"peer": {primaryURL, fallback.URL}}, WithProbeTimeout(time.Millisecond))
	pool.afterFunc = probe.afterFunc

	resp, chosen, err := pool.DoOnce(context.Background(), client, "peer", http.MethodPost, "/up", &zeroReader{n: 100 << 10}, "application/zstd")
	if err != nil {
		t.Fatalf("DoOnce: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if chosen != fallback.URL || string(got) != strconv.Itoa(100<<10) {
		t.Fatalf("chosen %s, fallback read %s bytes; want the fallback and the whole body", chosen, got)
	}
}

// A single-use body that was partly sent is never sent to a fallback: the
// request fails instead.
func TestDoOnceNeverResendsPartlySentBody(t *testing.T) {
	var fallbackHits atomic.Int32
	fallback := countingServer(&fallbackHits)
	defer fallback.Close()

	// The primary reads a little of the body and then drops the connection.
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(io.Discard, r.Body, 1024)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	defer primary.Close()

	pool := NewEndpointPool(map[string][]string{"peer": {primary.URL, fallback.URL}}, WithProbeTimeout(time.Hour))
	body := &zeroReader{n: 64 << 20}
	_, _, err := pool.DoOnce(context.Background(), http.DefaultClient, "peer", http.MethodPost, "/up", body, "application/zstd")
	if !errors.Is(err, ErrBodyStarted) {
		t.Fatalf("DoOnce error = %v, want ErrBodyStarted", err)
	}
	if fallbackHits.Load() != 0 {
		t.Fatalf("fallback got %d requests, want 0", fallbackHits.Load())
	}
}

// A probe that fires once the response has arrived does not cut the
// response body (the old probe wrapped the whole exchange).
func TestDoResponseBodyOutlivesProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		bw := bufio.NewWriter(w)
		for range 64 {
			_, _ = bw.Write(make([]byte, 16<<10))
		}
		_ = bw.Flush()
	}))
	defer srv.Close()
	var fbHits atomic.Int32
	fb := countingServer(&fbHits)
	defer fb.Close()

	probe := &manualProbe{}
	pool := NewEndpointPool(map[string][]string{"peer": {srv.URL, fb.URL}}, WithProbeTimeout(time.Millisecond))
	pool.afterFunc = probe.afterFunc
	resp, _, err := pool.Do(context.Background(), http.DefaultClient, "peer", http.MethodGet, "/", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	probe.fireAll()
	n, err := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err != nil || n != 64*16<<10 {
		t.Fatalf("read %d bytes, err %v; want the whole body", n, err)
	}
}
