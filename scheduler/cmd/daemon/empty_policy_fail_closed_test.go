// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	rootconfig "github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

// A fresh database (no policy revision) with require_client_cert, bootstrap admins and no
// policy_file fails closed: a valid client certificate that is not a bootstrap admin is
// refused on ordinary routes until the first revision is seeded.
func TestInitAuthEmptyDBPolicyFailsClosedWithBootstrapAdmins(t *testing.T) {
	dir := t.TempDir()
	ca, srvCert, srvKey, cliCert, cliKey := mkCerts(t, dir) // client CN team-lead
	mux := http.NewServeMux()
	for _, route := range []string{"GET /v1/jobs", "POST /v1/jobs", "PUT /v1/policy"} {
		mux.HandleFunc(route, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	}
	cliTLS, err := rootconfig.ResolveClientTLS(rootconfig.ClientTLSOptions{CertFile: cliCert, KeyFile: cliKey, CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cliTLS}}

	start := func(t *testing.T, admins []string) (string, *auth.StorePolicyHolder, func(http.Handler) http.Handler) {
		t.Helper()
		cfg := &config.Config{
			DB: filepath.Join(t.TempDir(), "sched.db"),
			Auth: &config.AuthConfig{
				MTLS:            &config.AuthMTLSConfig{Enabled: true, CAFile: ca, CertFile: srvCert, KeyFile: srvKey, RequireClientCert: true},
				BootstrapAdmins: admins,
			},
		}
		dbPolicy := &auth.StorePolicyHolder{}
		mw, srvTLS, _, policyFn, _, err := initAuth(context.Background(), cfg, nil, dbPolicy, nil)
		if err != nil {
			t.Fatalf("initAuth: %v", err)
		}
		if policyFn() != nil {
			t.Fatal("fresh database must have no policy")
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := newAPIServer(mw(mux), srvTLS)
		errs := serveAll(srv, []net.Listener{ln})
		t.Cleanup(func() { _ = srv.Close(); <-errs })
		return "https://" + ln.Addr().String(), dbPolicy, mw
	}
	do := func(t *testing.T, method, url string) int {
		t.Helper()
		req, _ := http.NewRequest(method, url, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	t.Run("non-admin certificate refused", func(t *testing.T) {
		url, dbPolicy, mw := start(t, []string{"root"})
		for _, c := range []struct{ method, path string }{{"GET", "/v1/jobs"}, {"POST", "/v1/jobs"}, {"PUT", "/v1/policy"}} {
			if got := do(t, c.method, url+c.path); got != http.StatusForbidden {
				t.Errorf("%s %s = %d, want 403", c.method, c.path, got)
			}
		}
		// loopback (allow_loopback defaults on) may still seed revision 1
		req := httptest.NewRequest(http.MethodPut, "/v1/policy", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		rw := httptest.NewRecorder()
		mw(mux).ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Errorf("loopback PUT /v1/policy = %d, want 200", rw.Code)
		}
		// once seeded, the policy governs
		if err := dbPolicy.SetRevision(1, []byte(`{"nexus":[{"principals":["team-lead"],"capabilities":["*"]}]}`)); err != nil {
			t.Fatal(err)
		}
		if got := do(t, "GET", url+"/v1/jobs"); got != http.StatusOK {
			t.Errorf("after seeding GET /v1/jobs = %d, want 200", got)
		}
	})

	t.Run("bootstrap admin seeds", func(t *testing.T) {
		url, _, _ := start(t, []string{"team-lead"})
		for _, c := range []struct{ method, path string }{{"PUT", "/v1/policy"}, {"GET", "/v1/jobs"}} {
			if got := do(t, c.method, url+c.path); got != http.StatusOK {
				t.Errorf("bootstrap admin %s %s = %d, want 200", c.method, c.path, got)
			}
		}
	})
}
