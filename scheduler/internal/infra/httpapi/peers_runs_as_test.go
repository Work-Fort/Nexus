package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// The peer takes a proxied request as this daemon's own, so the identity that
// runs in a VM is refused here, whatever the policy grants it, and also without
// a policy.
func TestPeerProxyRefusesTheIdentityInTheVM(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["bot", "admin"], "capabilities": ["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var acted []string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/vms/agent", "GET /v1/vms/id-agent":
			_, _ = io.WriteString(w, `{"id":"id-agent","name":"agent","owner":"x","tags":[],"runs_as":"bot"}`)
		case "GET /v1/vms/old", "GET /v1/vms/id-old":
			// A host too old to know runs_as.
			_, _ = io.WriteString(w, `{"id":"id-old","name":"old","owner":"x","tags":[]}`)
		case "GET /v1/drives/d-agent":
			_, _ = io.WriteString(w, `{"id":"d1","name":"d-agent","vm_id":"id-agent"}`)
		case "GET /v1/drives/d-old":
			_, _ = io.WriteString(w, `{"id":"d2","name":"d-old","vm_id":"id-old"}`)
		case "GET /v1/devices/free":
			_, _ = io.WriteString(w, `{"id":"d3","name":"free"}`)
		default:
			body, _ := io.ReadAll(r.Body)
			acted = append(acted, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		}
	}))
	defer peer.Close()

	type call struct {
		principal          auth.Principal
		method, path, body string
		want               int
		acted              string
	}
	bot := auth.Principal{Subject: "bot", AuthMethod: "apikey"}
	admin := auth.Principal{Subject: "admin", AuthMethod: "apikey"}
	botPeer := auth.Principal{Subject: "bot", PeerID: "bot", AuthMethod: "mtls"}
	calls := []call{
		{bot, "POST", "/v1/vms/agent/stop", "", 403, ""},
		{bot, "DELETE", "/v1/vms/agent", "", 403, ""},
		{bot, "PATCH", "/v1/vms/agent", `{"runs_as":""}`, 403, ""},
		{bot, "PUT", "/v1/vms/agent/tags", `{"tags":[]}`, 403, ""},
		{bot, "PUT", "/v1/vms/agent/health-check", `{"disabled":true}`, 403, ""},
		{bot, "POST", "/v1/vms/agent/snapshots/s/restore", "", 403, ""},
		{bot, "DELETE", "/v1/vms/agent/snapshots/s", "", 403, ""},
		{bot, "POST", "/v1/vms/agent/migrate", `{}`, 403, ""},
		{bot, "POST", "/v1/drives/d-agent/detach", "", 403, ""},
		{bot, "POST", "/v1/devices/free/attach", `{"vm_id":"agent"}`, 403, ""},
		{bot, "POST", "/v1/vms/agent/exec", `{"cmd":["id"]}`, 200, `POST /v1/vms/agent/exec {"cmd":["id"]}`},
		{bot, "POST", "/v1/vms/agent/heartbeat", "", 200, "POST /v1/vms/agent/heartbeat"},
		{bot, "POST", "/v1/vms/agent/snapshots", `{"name":"n"}`, 200, `POST /v1/vms/agent/snapshots {"name":"n"}`},
		{bot, "POST", "/v1/vms/agent/export", "", 200, "POST /v1/vms/agent/export"},
		{bot, "POST", "/v1/vms/old/stop", "", 200, "POST /v1/vms/id-old/stop"},
		{bot, "POST", "/v1/drives/d-old/detach", "", 200, "POST /v1/drives/d-old/detach"},
		{bot, "POST", "/v1/devices/free/detach", "", 200, "POST /v1/devices/free/detach"},
		{bot, "POST", "/v1/devices/free/attach", `{"vm_id":"old"}`, 200, `POST /v1/devices/free/attach {"vm_id":"old"}`},
		{admin, "POST", "/v1/vms/agent/stop", "", 200, "POST /v1/vms/id-agent/stop"},
		{admin, "POST", "/v1/drives/d-agent/detach", "", 200, "POST /v1/drives/d-agent/detach"},
		{botPeer, "POST", "/v1/vms/agent/stop", "", 200, "POST /v1/vms/agent/stop"},
	}
	for _, policy := range []func() *auth.PolicyEngine{func() *auth.PolicyEngine { return pe }, nil} {
		mux := http.NewServeMux()
		RegisterPeersWithHealthTransport(mux, []Peer{{Name: "p", URL: peer.URL}}, true, nil, nil, "head", policy, nil)
		var as auth.Principal
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), as)))
		}))
		for _, c := range calls {
			acted, as = nil, c.principal
			req, _ := http.NewRequest(c.method, front.URL+"/v1/peers/p"+c.path, strings.NewReader(c.body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			out, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != c.want || strings.Join(acted, ",") != c.acted ||
				(c.want == 403 && !strings.Contains(string(out), "another identity")) {
				t.Errorf("policy %v, %s %s %s: %d %s, peer did %q; want %d, %q",
					policy != nil, c.principal.Subject, c.method, c.path, resp.StatusCode, out, acted, c.want, c.acted)
			}
		}
		front.Close()
	}
}
