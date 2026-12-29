// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

var linkKey = []byte("0123456789abcdef0123456789abcdef-test-key")

type linkNode struct {
	*scopeAPI
	results string
	hits    *atomic.Int64 // requests this node's origin served
	clock   *atomic.Int64 // Unix seconds
}

// newLinkNode is a daemon holding build job "pa" of projA, with one artifact on disk, and a
// signed-link backend whose origin is this node's own server (or origin when set).
func newLinkNode(t *testing.T, origin string) *linkNode {
	t.Helper()
	root := t.TempDir()
	a := newScopeAPIOutputs(t, oversightPolicy, root)
	dir := &fakeDirectory{snap: domain.DirectorySnapshot{
		Projects:     map[string]domain.DirectoryProject{projA: {ID: projA, TeamID: "team-a", LeadAgentIDs: []string{"agt_lead"}}},
		ActiveAgents: map[string]bool{"agt_lead": true, "agt_peer": true},
	}}
	a.svc.SetProjectDirectory(dir)
	a.svc.SetOIDCIssuer(issuer)
	n := &linkNode{scopeAPI: a, results: root, hits: &atomic.Int64{}, clock: &atomic.Int64{}}
	n.clock.Store(time.Now().Unix())
	inner := a.srv.Config.Handler
	a.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, domain.ArtifactLinkPathPrefix) {
			n.hits.Add(1)
		}
		inner.ServeHTTP(w, r)
	})
	if origin == "" {
		origin = a.srv.URL
	}
	a.svc.SetArtifactLinks(&service.ArtifactLinkConfig{Origin: origin, Key: linkKey, TTL: time.Minute,
		Now: func() time.Time { return time.Unix(n.clock.Load(), 0) }})
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pa", projA)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	n.putArtifact(t, "bin/app", "artifact bytes v1")
	return n
}

// putArtifact writes name with content and records it on the job.
func (n *linkNode) putArtifact(t *testing.T, name, content string) {
	t.Helper()
	p := filepath.Join(n.results, "pa", domain.ArtifactsDir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	n.update(t, func(j *domain.Job) {
		if j.Run.Build == nil {
			j.Run.Build = &domain.BuildRun{}
		}
		j.Run.Build.Artifacts = []domain.Artifact{{Name: name, Bytes: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}}
		j.Run.Build.ArtifactsRemoved = false
	})
}

func (n *linkNode) update(t *testing.T, f func(*domain.Job)) {
	t.Helper()
	j, err := n.store.GetJob(context.Background(), "pa")
	if err != nil {
		t.Fatal(err)
	}
	f(j)
	if err := n.store.UpdateJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
}

type linkAnswer struct {
	Name, SHA256, Bytes, URL string
	ExpiresAt                string `json:"expires_at"`
}

func (n *linkNode) link(t *testing.T, attempt int, name string) linkAnswer {
	t.Helper()
	code, body := n.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", attempt, `,"name":"`+name+`"`))
	if code != 200 {
		t.Fatalf("link: %d %s", code, body)
	}
	// the answer is the Proto message in its canonical snake_case wire form
	if !strings.Contains(body, `"expires_at"`) || strings.Contains(body, `"expiresAt"`) {
		t.Fatalf("link answer not in the canonical wire form: %s", body)
	}
	var m nexusv1.DelegatedJobArtifactLinkResponse
	if err := wire.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("link answer does not decode as the Proto message: %v %s", err, body)
	}
	if err := (protojson.UnmarshalOptions{}).Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("link answer does not decode strictly: %v %s", err, body)
	}
	if m.GetName() != name || m.GetUrl() == "" || m.GetExpiresAt() == nil || m.GetSha256() == "" {
		t.Fatalf("incomplete Proto link answer: %s", body)
	}
	var l linkAnswer
	if err := json.Unmarshal([]byte(body), &l); err != nil {
		t.Fatal(err)
	}
	if l.Name != name || l.SHA256 == "" || l.URL == "" || l.ExpiresAt == "" {
		t.Fatalf("incomplete link answer: %s", body)
	}
	return l
}

func download(t *testing.T, u string) (int, http.Header, string) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// A viewer downloads the artifact with the link, straight from the node's origin, and gets
// exactly the recorded bytes, with headers that keep the link out of referrers and caches.
func TestArtifactLinkDownload(t *testing.T) {
	if auth.ArtifactLinkPathPrefix != domain.ArtifactLinkPathPrefix {
		t.Fatalf("the authentication exemption %q is not the route %q", auth.ArtifactLinkPathPrefix, domain.ArtifactLinkPathPrefix)
	}
	n := newLinkNode(t, "")
	l := n.link(t, 1, "bin/app")
	if !strings.HasPrefix(l.URL, n.srv.URL+domain.ArtifactLinkPathPrefix) {
		t.Fatalf("link not on the configured origin: %s", l.URL)
	}
	if strings.Contains(l.URL, n.results) || strings.Contains(l.URL, "/artifacts/content") || strings.Contains(l.URL, "bin/app") {
		t.Errorf("link leaks a path or the legacy route: %s", l.URL)
	}
	code, h, body := download(t, l.URL)
	sum := sha256.Sum256([]byte(body))
	if code != 200 || body != "artifact bytes v1" || hex.EncodeToString(sum[:]) != l.SHA256 || l.Bytes != itoa(len(body)) {
		t.Fatalf("download: %d %q (link %+v)", code, body, l)
	}
	for k, v := range map[string]string{"Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
		"Content-Disposition": `attachment; filename="app"`, "X-Artifact-Sha256": l.SHA256} {
		if h.Get(k) != v {
			t.Errorf("header %s = %q, want %q", k, h.Get(k), v)
		}
	}
	// the link may be used again until it expires
	if code, _, _ := download(t, l.URL); code != 200 {
		t.Errorf("second download: %d", code)
	}
	// the answer itself is not cached either
	_, hdr := n.doHeaders(t, "service-flow", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 1, `,"name":"bin/app"`))
	if hdr.Get("Cache-Control") != "no-store" || hdr.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("link answer headers: %v", hdr)
	}
	// an artifact the job doesn't have, and a viewer who may not read the job
	if code, body := n.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 1, `,"name":"nope"`)); code != 404 || strings.Contains(body, `"url"`) {
		t.Errorf("unknown artifact: %d %s", code, body)
	}
	if code, body := n.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_peer", opArtifact, projA, "pa", 1, `,"name":"bin/app"`)); code != 403 || strings.Contains(body, `"url"`) {
		t.Errorf("peer viewer: %d %s", code, body)
	}
}

func (n *linkNode) doHeaders(t *testing.T, as, path, body string) (int, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("POST", n.srv.URL+path, strings.NewReader(body))
	req.Header.Set("As", as)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header
}

// The job is held by a storage node, not the head: the link points at the storage node's
// origin and the viewer downloads from it; the head serves none of it.
func TestArtifactLinkRemoteStorageNode(t *testing.T) {
	head := newLinkNode(t, "")
	storage := newLinkNode(t, "")
	l := storage.link(t, 1, "bin/app")
	if strings.HasPrefix(l.URL, head.srv.URL) || !strings.HasPrefix(l.URL, storage.srv.URL) {
		t.Fatalf("link not on the storage node's origin: %s", l.URL)
	}
	if code, _, body := download(t, l.URL); code != 200 || body != "artifact bytes v1" {
		t.Fatalf("download from the storage node: %d %q", code, body)
	}
	if got := head.hits.Load(); got != 0 {
		t.Errorf("the head node served %d artifact-link requests", got)
	}
	if got := storage.hits.Load(); got != 1 {
		t.Errorf("the storage node served %d artifact-link requests, want 1", got)
	}
	// the head refuses the storage node's link: it is bound to the storage node's origin
	u, _ := url.Parse(l.URL)
	if code, _, body := download(t, head.srv.URL+u.Path); code != 403 || body == "artifact bytes v1" {
		t.Errorf("storage link on the head: %d %q", code, body)
	}
}

// A daemon never relays artifact bytes: the origin refuses a request another daemon forwarded,
// even with a valid link.
func TestArtifactLinkRefusesForwarded(t *testing.T) {
	n := newLinkNode(t, "")
	l := n.link(t, 1, "bin/app")
	req, _ := http.NewRequest(http.MethodGet, l.URL, nil)
	req.Header.Set("X-Nexus-Via", "head")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || strings.Contains(string(b), "artifact bytes") {
		t.Errorf("forwarded download: %d %q", resp.StatusCode, b)
	}
	if code, _, body := download(t, l.URL); code != 200 || body != "artifact bytes v1" {
		t.Errorf("direct download after the refusal: %d %q", code, body)
	}
}

func TestArtifactLinkExpired(t *testing.T) {
	n := newLinkNode(t, "")
	l := n.link(t, 1, "bin/app")
	n.clock.Add(61)
	if code, _, body := download(t, l.URL); code != 410 || strings.Contains(body, "artifact bytes") {
		t.Errorf("expired link: %d %q", code, body)
	}
}

// tokenOf returns the token of a link and re-signs claims changed by f with key.
func resign(t *testing.T, key []byte, tok string, f func(*domain.ArtifactLinkClaims)) string {
	t.Helper()
	c, err := domain.VerifyArtifactLink(linkKey, mustOrigin(t, tok), tok, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f(&c)
	out, err := domain.SignArtifactLink(key, c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustOrigin(t *testing.T, tok string) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	var c domain.ArtifactLinkClaims
	b, err := decodeB64(parts[1])
	if err != nil || json.Unmarshal(b, &c) != nil {
		t.Fatalf("token payload: %v", err)
	}
	return c.Origin
}

func TestArtifactLinkTamperedRejected(t *testing.T) {
	n := newLinkNode(t, "")
	l := n.link(t, 1, "bin/app")
	base := n.srv.URL + domain.ArtifactLinkPathPrefix
	tok := strings.TrimPrefix(l.URL, base)
	flip := []byte(tok)
	if flip[len(flip)-2] == 'A' {
		flip[len(flip)-2] = 'B'
	} else {
		flip[len(flip)-2] = 'A'
	}
	for name, bad := range map[string]string{
		"bad signature":   string(flip),
		"other key":       resign(t, []byte("another-key-another-key-another-key!!"), tok, func(*domain.ArtifactLinkClaims) {}),
		"wrong origin":    resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.Origin = "https://other.invalid" }),
		"wrong job":       resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.JobID = "pb" }),
		"wrong attempt":   resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.Attempt = 2 }),
		"wrong digest":    resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.SHA256 = strings.Repeat("0", 64) }),
		"wrong size":      resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.Bytes++ }),
		"other artifact":  resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.Name = "bin/other" }),
		"garbage":         "v1.not-a-token",
		"no version":      strings.TrimPrefix(tok, "v1."),
		"payload swapped": "v1." + strings.Split(resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.Name = "x" }), ".")[1] + "." + strings.Split(tok, ".")[2],
	} {
		if code, _, body := download(t, base+bad); code != 403 || strings.Contains(body, "artifact bytes") {
			t.Errorf("%s: %d %q", name, code, body)
		}
	}
	// the untouched link still works
	if code, _, _ := download(t, l.URL); code != 200 {
		t.Errorf("valid link: %d", code)
	}
}

// Replacing, retrying or removing the artifact never makes an issued link serve something
// else: it fails closed.
func TestArtifactLinkNeverRetargeted(t *testing.T) {
	t.Run("replaced", func(t *testing.T) {
		n := newLinkNode(t, "")
		l := n.link(t, 1, "bin/app")
		n.putArtifact(t, "bin/app", "artifact bytes v2")
		if code, _, body := download(t, l.URL); code != 403 || strings.Contains(body, "artifact bytes") {
			t.Errorf("replaced artifact: %d %q", code, body)
		}
		// a new link serves the new artifact
		if code, _, body := download(t, n.link(t, 1, "bin/app").URL); code != 200 || body != "artifact bytes v2" {
			t.Errorf("new link: %d %q", code, body)
		}
	})
	t.Run("file changed on disk", func(t *testing.T) {
		n := newLinkNode(t, "")
		l := n.link(t, 1, "bin/app")
		// same size, other bytes, the record unchanged
		if err := os.WriteFile(filepath.Join(n.results, "pa", domain.ArtifactsDir, "bin", "app"), []byte("artifact bytes v9"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, body := download(t, l.URL); code != 403 || strings.Contains(body, "artifact bytes") {
			t.Errorf("changed file: %d %q", code, body)
		}
	})
	t.Run("retried", func(t *testing.T) {
		n := newLinkNode(t, "")
		l := n.link(t, 1, "bin/app")
		tok := strings.TrimPrefix(l.URL, n.srv.URL+domain.ArtifactLinkPathPrefix)
		// the retry is attempt 2 of the chain, with its own artifact under the same name
		j, err := n.store.GetJob(context.Background(), "pa")
		if err != nil {
			t.Fatal(err)
		}
		r := *j
		r.ID, r.RetryOf, r.Attempt, r.Run = "pa2", "pa", 2, domain.RunRecord{}
		if err := n.store.CreateJob(context.Background(), &r); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(n.results, "pa2", domain.ArtifactsDir, "bin", "app")
		if err := os.MkdirAll(filepath.Dir(other), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(other, []byte("artifact bytes r2"), 0o644); err != nil {
			t.Fatal(err)
		}
		// the issued link keeps serving attempt 1's own bytes, never the retry's
		if code, _, body := download(t, l.URL); code != 200 || body != "artifact bytes v1" {
			t.Errorf("link after a retry: %d %q", code, body)
		}
		// attempt 1's claims never reach the retry's job, nor attempt 2 under the first id
		for name, bad := range map[string]string{
			"retry job, attempt 1": resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.JobID = "pa2" }),
			"first job, attempt 2": resign(t, linkKey, tok, func(c *domain.ArtifactLinkClaims) { c.Attempt = 2 }),
		} {
			if code, _, body := download(t, n.srv.URL+domain.ArtifactLinkPathPrefix+bad); code != 403 || strings.Contains(body, "artifact bytes") {
				t.Errorf("%s: %d %q", name, code, body)
			}
		}
		// a stale attempt in the request gets no link
		if code, body := n.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 2, `,"name":"bin/app"`)); code != 409 {
			t.Errorf("link for another attempt: %d %s", code, body)
		}
	})
	t.Run("removed", func(t *testing.T) {
		n := newLinkNode(t, "")
		l := n.link(t, 1, "bin/app")
		n.update(t, func(j *domain.Job) { j.Run.Build.ArtifactsRemoved = true })
		if code, _, body := download(t, l.URL); code != 403 || strings.Contains(body, "artifact bytes") {
			t.Errorf("removed record: %d %q", code, body)
		}
	})
	t.Run("deleted file", func(t *testing.T) {
		n := newLinkNode(t, "")
		l := n.link(t, 1, "bin/app")
		if err := os.RemoveAll(filepath.Join(n.results, "pa", domain.ArtifactsDir)); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := download(t, l.URL); code != 403 {
			t.Errorf("deleted file: %d", code)
		}
	})
}

// Without a configured viewer-reachable origin the route stays a typed 503: no link, no
// legacy content URL, no bytes; and the download route answers 503 too.
func TestArtifactLinkUnconfigured(t *testing.T) {
	n := newLinkNode(t, "")
	l := n.link(t, 1, "bin/app")
	n.svc.SetArtifactLinks(nil)
	code, body := n.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 1, `,"name":"bin/app"`))
	if code != 503 || strings.Contains(body, `"url"`) || strings.Contains(body, "/artifacts/content") || strings.Contains(body, "artifact bytes") {
		t.Errorf("unconfigured: %d %s", code, body)
	}
	if code, _, body := download(t, l.URL); code != 503 || strings.Contains(body, "artifact bytes") {
		t.Errorf("download without a backend: %d %q", code, body)
	}
	// an empty origin is no backend either
	n.svc.SetArtifactLinks(&service.ArtifactLinkConfig{Origin: "", Key: linkKey})
	if code, _ := n.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 1, `,"name":"bin/app"`)); code != 503 {
		t.Errorf("empty origin: %d", code)
	}
}

// The URL comes from the configured origin, never the request's Host or forwarded headers.
func TestArtifactLinkOriginNotFromRequest(t *testing.T) {
	n := newLinkNode(t, "https://artifacts.example.test:8443")
	req, _ := http.NewRequest("POST", n.srv.URL+"/v1/delegated/jobs/pa/artifact", strings.NewReader(delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 1, `,"name":"bin/app"`)))
	req.Header.Set("As", "service-flow")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Host", "evil.invalid")
	req.Header.Set("Forwarded", "host=evil.invalid")
	req.Host = "evil.invalid"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var l linkAnswer
	_ = json.Unmarshal(b, &l)
	if resp.StatusCode != 200 || !strings.HasPrefix(l.URL, "https://artifacts.example.test:8443"+domain.ArtifactLinkPathPrefix) || strings.Contains(string(b), "evil") {
		t.Errorf("link: %d %s", resp.StatusCode, b)
	}
}

func decodeB64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// The request log never has a link's token.
func TestArtifactLinkTokenNotLogged(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := httpapi.WithMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}), log)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", domain.ArtifactLinkPathPrefix+"v1.secret-payload.secret-sig", nil))
	if strings.Contains(buf.String(), "secret") || !strings.Contains(buf.String(), "[redacted]") {
		t.Errorf("logged: %s", buf.String())
	}
}
