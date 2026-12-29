package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func peerDaemon(t *testing.T, name string) (*httptest.Server, *[]string) {
	t.Helper()
	var seen []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" via="+r.Header.Get(viaHeader))
		if r.URL.Path == "/v1/queue" {
			_, _ = io.WriteString(w, `{"machine":"`+name+`","installed":"baseline","counts":{},"version":"v1"}`)
			return
		}
		_, _ = io.WriteString(w, "peer "+name+" answered "+r.URL.Path)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s, &seen
}

func proxyFixture(t *testing.T, allowWrite bool) (*httptest.Server, *[]string) {
	t.Helper()
	peer, seen := peerDaemon(t, "periph")
	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()
	mux := http.NewServeMux()
	RegisterPeers(mux, []Peer{{Name: "periph", URL: peer.URL}, {Name: "gone", URL: deadURL, Labels: map[string]string{"role": "spare"}}}, allowWrite, nil, "head")
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	return front, seen
}

func get(t *testing.T, method, url string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader("{}"))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPeerListHasHealthAndNoAddresses(t *testing.T) {
	front, _ := proxyFixture(t, false)
	code, body := get(t, "GET", front.URL+"/v1/peers", nil)
	if code != 200 || !strings.Contains(body, `"self":"head"`) || !strings.Contains(body, `"allow_write":false`) ||
		!strings.Contains(body, `"health":"up"`) || !strings.Contains(body, `"health":"down: `) || strings.Contains(body, `"url"`) ||
		!strings.Contains(body, `"labels":{"role":"spare"}`) { // a peer that is down shows the labels of peers.list
		t.Fatalf("%d %s", code, body)
	}
}

func TestPeerProxyForwardsReadsOnly(t *testing.T) {
	front, seen := proxyFixture(t, false)
	code, body := get(t, "GET", front.URL+"/v1/peers/periph/v1/jobs?limit=5", nil)
	if code != 200 || body != "peer periph answered /v1/jobs" {
		t.Fatalf("%d %s", code, body)
	}
	if last := (*seen)[len(*seen)-1]; last != "GET /v1/jobs?limit=5 via=head" {
		t.Errorf("the peer saw %q", last)
	}
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/v1/peers/periph/v1/jobs", 403},       // read-only
		{"DELETE", "/v1/peers/periph/v1/jobs/x", 403},   // read-only
		{"GET", "/v1/peers/periph/v1/daemon/stop", 403}, // never
		{"GET", "/v1/peers/periph/v1/peers", 403},       // never twice
		{"GET", "/v1/peers/periph/mcp", 403},            // only /v1/
		{"GET", "/v1/peers/periph/v1/../mcp", 403},      // no dot-dot
		{"GET", "/v1/peers/nobody/v1/queue", 404},       // not in the configuration
		{"GET", "/v1/peers/gone/v1/queue", 502},         // down peer: a clear answer
	} {
		if code, body := get(t, c.method, front.URL+c.path, nil); code != c.want {
			t.Errorf("%s %s: %d %s, want %d", c.method, c.path, code, body, c.want)
		}
	}
}

func TestPeerProxyWritesWhenAllowed(t *testing.T) {
	front, seen := proxyFixture(t, true)
	if code, _ := get(t, "POST", front.URL+"/v1/peers/periph/v1/jobs/j1/cancel", nil); code != 200 {
		t.Fatalf("POST: %d", code)
	}
	if last := (*seen)[len(*seen)-1]; !strings.HasPrefix(last, "POST /v1/jobs/j1/cancel") {
		t.Errorf("the peer saw %q", last)
	}
	// stopping or restarting a peer's daemon stays a local act even with writes on
	for _, dp := range []string{"/v1/peers/periph/v1/daemon/stop", "/v1/peers/periph/v1/daemon/restart"} {
		if code, _ := get(t, "POST", front.URL+dp, nil); code != 403 {
			t.Errorf("%s: %d, want 403", dp, code)
		}
	}
}

// A head never relays artifact bytes: the signed download route of a peer is not forwarded.
func TestPeerProxyDoesNotForwardArtifactLinks(t *testing.T) {
	front, seen := proxyFixture(t, true)
	n := len(*seen)
	for _, m := range []string{"GET", "HEAD"} {
		for _, path := range []string{"/v1/peers/periph/v1/artifact-links/tok", "/v1/peers/periph/v1/artifact-links/v1.a.b"} {
			if code, _ := get(t, m, front.URL+path, nil); code != 403 {
				t.Errorf("%s %s: %d, want 403", m, path, code)
			}
		}
	}
	if len(*seen) != n {
		t.Errorf("an artifact-link request reached the peer: %v", (*seen)[n:])
	}
}

func TestPeerProxyDoesNotForwardTwice(t *testing.T) {
	front, seen := proxyFixture(t, true)
	n := len(*seen)
	via := map[string]string{viaHeader: "other"}
	for _, path := range []string{"/v1/peers", "/v1/peers/periph/v1/queue"} {
		if code, _ := get(t, "GET", front.URL+path, via); code != 404 {
			t.Errorf("%s with %s: %d", path, viaHeader, code)
		}
	}
	if len(*seen) != n {
		t.Errorf("a request that was forwarded once reached the peer again: %v", (*seen)[n:])
	}
}

// A forwarded answer that takes longer than the server's WriteTimeout (a large download over
// a slow link) is not cut off.
func TestPeerProxyForwardOutlastsWriteTimeout(t *testing.T) {
	content := strings.Repeat("0123456789abcdef", 256) // 4 KiB, sent 256 bytes per 15 ms: ~240 ms
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, content)
	}))
	t.Cleanup(peer.Close)
	mux := http.NewServeMux()
	RegisterPeers(mux, []Peer{{Name: "periph", URL: peer.URL}}, false, nil, "head")
	front := httptest.NewUnstartedServer(mux)
	front.Config.WriteTimeout = 80 * time.Millisecond
	front.Listener = TrickleListener(front.Listener, 256, 15*time.Millisecond)
	front.Start()
	t.Cleanup(front.Close)
	began := time.Now()
	resp, err := http.Get(front.URL + "/v1/peers/periph/v1/jobs/b1/artifacts/content?name=cli")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(b) != content {
		t.Fatalf("forward: %d %v, %d of %d bytes after %v", resp.StatusCode, err, len(b), len(content), time.Since(began))
	}
	if time.Since(began) < 80*time.Millisecond {
		t.Fatalf("the forward did not outlast the write timeout (%v): the test proves nothing", time.Since(began))
	}
}

// Storage usage is never read through a peer: the peer would see this daemon's node
// certificate (Fort-wide totals and every private bucket), not the original caller.
func TestPeerProxyDoesNotForwardStorageUsage(t *testing.T) {
	front, seen := proxyFixture(t, false)
	n := len(*seen)
	for _, m := range []string{"GET", "HEAD"} {
		for _, path := range []string{"/v1/peers/periph/v1/storage/usage", "/v1/peers/periph/v1/storage/usage?bucket_kind=drive"} {
			if code, _ := get(t, m, front.URL+path, nil); code != 403 {
				t.Errorf("%s %s: %d, want 403", m, path, code)
			}
		}
	}
	if len(*seen) != n {
		t.Errorf("a storage usage request reached the peer: %v", (*seen)[n:])
	}
}
