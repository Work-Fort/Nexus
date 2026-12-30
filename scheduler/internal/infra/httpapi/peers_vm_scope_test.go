package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// The peer takes a proxied request as this daemon's own, so the caller's
// vm_scope has to hold here.
func TestPeerProxyAppliesVMScope(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["scoped"], "capabilities": ["vm:launch", "vm:exec"], "vm_scope": {"tags": ["agent"]}},
		{"principals": ["launcher"], "capabilities": ["vm:launch"]},
		{"principals": ["full"], "capabilities": ["vm:launch", "vm:exec"]},
		{"principals": ["reader"], "capabilities": ["build:submit"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	var acted []string
	vm := func(name, tag string) string {
		return `{"id":"id-` + name + `","name":"` + name + `","owner":"x","tags":["` + tag + `"],"env":{"TOKEN":"hush-` + name + `"}}`
	}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/vms":
			_, _ = io.WriteString(w, "["+vm("in", "agent")+","+vm("out", "web")+"]")
		case "GET /v1/vms/in":
			_, _ = io.WriteString(w, vm("in", "agent"))
		case "GET /v1/vms/out":
			_, _ = io.WriteString(w, vm("out", "web"))
		default:
			acted = append(acted, r.Method+" "+r.URL.Path)
		}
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
		acted            string
	}{
		{"scoped", "POST", "/v1/vms/in/stop", 200, "POST /v1/vms/id-in/stop"},
		{"scoped", "POST", "/v1/vms/out/stop", 403, ""},
		{"scoped", "GET", "/v1/vms/in/logs", 200, "GET /v1/vms/id-in/logs"},
		{"scoped", "GET", "/v1/vms/out/logs", 403, ""},
		{"scoped", "GET", "/v1/vms/in/console", 200, "GET /v1/vms/id-in/console"},
		{"scoped", "GET", "/v1/vms/out/console", 403, ""},
		{"scoped", "GET", "/v1/vms/in/exec/stream", 200, "GET /v1/vms/id-in/exec/stream"},
		{"scoped", "GET", "/v1/vms/out/exec/stream", 403, ""},
		{"launcher", "GET", "/v1/vms/out/exec/stream", 403, ""},
		{"reader", "GET", "/v1/vms/in/exec/stream", 403, ""},
		{"scoped", "POST", "/v1/vms", 403, ""},
		{"scoped", "POST", "/v1/jobs", 200, "POST /v1/jobs"},
		// The VM is read for runs_as, so the request names the checked VM.
		{"launcher", "POST", "/v1/vms/out/stop", 200, "POST /v1/vms/id-out/stop"},
		{"launcher", "GET", "/v1/vms/out/console", 403, ""},
		{"full", "GET", "/v1/vms/out/console", 200, "GET /v1/vms/out/console"},
		{"reader", "GET", "/v1/vms/in/logs", 403, ""},
	} {
		acted = nil
		code, body := get(t, c.method, front.URL+"/v1/peers/p"+c.path, map[string]string{"As": c.as})
		if code != c.want || strings.Join(acted, ",") != c.acted {
			t.Errorf("%s %s %s: %d %s, peer did %q; want %d, %q", c.as, c.method, c.path, code, body, acted, c.want, c.acted)
		}
	}
	for as, want := range map[string]int{"scoped": 1, "reader": 0, "full": 2} {
		code, body := get(t, "GET", front.URL+"/v1/peers/p/v1/vms", map[string]string{"As": as})
		if code != 200 || strings.Count(body, "hush") != want || !strings.Contains(body, "id-out") {
			t.Errorf("list as %s: %d %s, want %d environments", as, code, body, want)
		}
	}
}
