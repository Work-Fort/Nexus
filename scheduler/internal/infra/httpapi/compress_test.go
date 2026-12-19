package httpapi

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gzipGet sends Accept-Encoding: gzip itself, so the transport does not decode the answer.
func gzipGet(t *testing.T, url string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// A binary download is streamed: the client reads the first chunk while the handler still
// waits to write the second.
func TestGzipJSONStreamsNonJSON(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(gzipJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("chunk1"))
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			return
		}
		_, _ = w.Write([]byte("chunk2"))
	})))
	defer srv.Close()
	resp := gzipGet(t, srv.URL+"/v1/jobs/x/artifacts/content")
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("a binary answer was encoded: %v", resp.Header)
	}
	first := make([]byte, 6)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "chunk1" {
		t.Fatalf("first chunk before the handler finished: %q %v", first, err)
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	if string(rest) != "chunk2" {
		t.Fatalf("rest %q", rest)
	}
}

// Without an explicit flush the bytes of a non-JSON answer still leave as they are written,
// never held whole: the client sees them while the handler is blocked.
func TestGzipJSONDoesNotBufferNonJSON(t *testing.T) {
	release := make(chan struct{})
	var heldBack atomic.Bool
	big := bytes.Repeat([]byte("x"), 64<<10) // past the server's own write buffer
	srv := httptest.NewServer(gzipJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(big)
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			heldBack.Store(true) // the client never saw the bytes while the handler ran
		}
	})))
	defer srv.Close()
	resp := gzipGet(t, srv.URL+"/v1/images/export")
	got := make([]byte, 1024)
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatal(err)
	}
	close(release)
	_, _ = io.Copy(io.Discard, resp.Body)
	if heldBack.Load() {
		t.Fatal("the bytes were held back until the handler returned")
	}
}

func TestGzipJSONCompressesJSON(t *testing.T) {
	doc := `{"rows":"` + strings.Repeat("a", 4096) + `"}`
	srv := httptest.NewServer(gzipJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, doc)
	})))
	defer srv.Close()
	resp := gzipGet(t, srv.URL+"/v1/jobs")
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("not compressed: %v", resp.Header)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	if string(b) != doc {
		t.Fatalf("body %d bytes", len(b))
	}
}

// A JSON answer past the buffer cap is sent as it is, streamed.
func TestGzipJSONStreamsJSONPastCap(t *testing.T) {
	old := gzipBufferCap
	gzipBufferCap = 16
	defer func() { gzipBufferCap = old }()
	release := make(chan struct{})
	srv := httptest.NewServer(gzipJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"a":"0123456789",`)
		_, _ = io.WriteString(w, `"b":"0123456789",`)
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			return
		}
		_, _ = io.WriteString(w, `"c":1}`)
	})))
	defer srv.Close()
	resp := gzipGet(t, srv.URL+"/v1/jobs")
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("encoded past the cap: %v", resp.Header)
	}
	first := make([]byte, 35)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatalf("held back past the cap: %q %v", first, err)
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	if string(first)+string(rest) != `{"a":"0123456789","b":"0123456789","c":1}` {
		t.Fatalf("body %q%q", first, rest)
	}
}

// Small and non-200 JSON answers are still sent as they are.
func TestGzipJSONLeavesErrorsAlone(t *testing.T) {
	srv := httptest.NewServer(gzipJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"title":"`+strings.Repeat("n", 4096)+`"}`)
	})))
	defer srv.Close()
	resp := gzipGet(t, srv.URL+"/v1/jobs/x")
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 404 || resp.Header.Get("Content-Encoding") != "" || !strings.HasPrefix(string(b), `{"title":"nnn`) {
		t.Fatalf("%d %v %d", resp.StatusCode, resp.Header, len(b))
	}
}
