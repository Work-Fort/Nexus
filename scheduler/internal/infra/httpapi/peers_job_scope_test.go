package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// The peer takes a proxied request as this daemon's own and would not limit its caller, so
// what changes jobs or bundles is not forwarded for a caller with a job_scope.
func TestPeerProxyRefusesScopedJobWrites(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}],
		"nexus": [
			{"principals": ["scoped"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["app"]}},
			{"principals": ["full"], "capabilities": ["build:submit"]},
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["auditor"], "capabilities": ["job:read_all"]}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	var acted []string
	peer := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		acted = append(acted, r.Method+" "+r.URL.Path)
	}))
	defer peer.Close()
	mux := http.NewServeMux()
	RegisterPeersWithHealthTransport(mux, []Peer{{Name: "p", URL: peer.URL}}, true, nil, nil, "head",
		func() *auth.PolicyEngine { return pe }, nil)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{Subject: r.Header.Get("As"), AuthMethod: "apikey"}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}))
	defer front.Close()

	for _, c := range []struct {
		as, method, path string
		want             int
	}{
		{"scoped", "POST", "/v1/jobs", 403},
		{"scoped", "POST", "/v1/jobs/validate", 403},
		{"scoped", "POST", "/v1/jobs/x/cancel", 403},
		{"scoped", "POST", "/v1/jobs%2Fx%2Fcancel", 403},
		{"scoped", "PUT", "/v1/jobs/x/priority", 403},
		{"scoped", "PUT", "/v1/bundles/b", 403},
		{"scoped", "DELETE", "/v1/bundles/b", 403},
		{"scoped", "POST", "/v1/cluster/placements", 403},
		{"scoped", "POST", "/v1/cluster/placed/x/cancel", 403},
		{"scoped", "POST", "/v1/worker/leases", 403},
		{"scoped", "GET", "/v1/jobs", 403}, // the peer would list every job as this daemon's
		{"scoped", "GET", "/v1/jobs/x/steps/1/log", 403},
		{"full", "GET", "/v1/jobs/x", 403}, // build:submit grants no reads of others' jobs
		{"admin", "GET", "/v1/jobs/x/artifacts", 200},
		{"auditor", "GET", "/v1/jobs", 200},
		{"scoped", "GET", "/v1/bundles/b", 200},
		{"scoped", "POST", "/v1/queue/pause", 200}, // not what build:submit covers
		{"full", "POST", "/v1/jobs", 200},
		{"full", "PUT", "/v1/bundles/b", 200},
		{"admitted by the acl", "POST", "/v1/jobs", 200},
	} {
		acted = nil
		code, body := get(t, c.method, front.URL+"/v1/peers/p"+c.path, map[string]string{"As": c.as})
		if code != c.want || (len(acted) > 0) != (c.want == 200) || (c.want == 403 && !strings.Contains(body, "job_scope") && !strings.Contains(body, "job:read_all")) {
			t.Errorf("%s %s %s: %d %s, peer did %q; want %d", c.as, c.method, c.path, code, body, acted, c.want)
		}
	}
}

// A forwarded request reaches the peer with this daemon's cluster-peer certificate, which cannot
// carry the original caller, so isolated job reads go through a peer for node:admin only, and are
// refused before anything is proxied.
func TestPeerProxyRefusesIsolatedReadsForNonAdmin(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}],
		"nexus": [
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["full"], "capabilities": ["build:submit"]}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	var acted []string
	peer := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		acted = append(acted, r.Method+" "+r.URL.Path)
	}))
	defer peer.Close()
	mux := http.NewServeMux()
	RegisterPeersWithHealthTransport(mux, []Peer{{Name: "p", URL: peer.URL}}, true, nil, nil, "head",
		func() *auth.PolicyEngine { return pe }, nil)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{Subject: r.Header.Get("As"), AuthMethod: "apikey"}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}))
	defer front.Close()
	for _, c := range []struct {
		as, method, path string
		want             int
	}{
		{"full", "GET", "/v1/jobs/iso-abc.p1", 403},
		{"full", "HEAD", "/v1/jobs/iso-abc.p1", 403},
		{"full", "GET", "/v1/jobs/iso-abc.p1/steps/s/log", 403},
		{"full", "GET", "/v1/jobs/iso-abc.p1/artifacts", 403},
		{"full", "GET", "/v1/jobs/x/../iso-abc.p1", 403},
		// ordinary jobs too: the peer can't tell whose they are (refusesJobRead)
		{"full", "GET", "/v1/jobs", 403},
		{"full", "GET", "/v1/jobs/plain", 403},
		{"admin", "GET", "/v1/jobs/plain", 200},
		{"admin", "GET", "/v1/jobs/iso-abc.p1", 200},
		// delegated reads are never forwarded, also not for node:admin
		{"admin", "POST", "/v1/delegated/jobs/j1/read", 403},
		{"admin", "POST", "/v1/delegated/jobs/j1/log", 403},
		{"full", "POST", "/v1/delegated/jobs/j1/artifact", 403},
	} {
		acted = nil
		code, _ := get(t, c.method, front.URL+"/v1/peers/p"+c.path, map[string]string{"As": c.as})
		if code != c.want || (len(acted) > 0) != (c.want == 200) {
			t.Errorf("%s %s %s: %d, peer did %q; want %d", c.as, c.method, c.path, code, acted, c.want)
		}
	}
}
