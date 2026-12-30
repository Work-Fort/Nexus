// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"
)

func mtlsRequest(method, path, cn string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: cn}}
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	r.RemoteAddr = "198.51.100.7:40000"
	return r
}

// With auth on, bootstrap admins configured and no policy revision yet, only bootstrap
// admins (and loopback, the peer token and allowlisted node peers) get through.
func TestMiddlewareEmptyPolicyFailsClosedWithBootstrapAdmins(t *testing.T) {
	t.Parallel()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	base := MiddlewareConfig{
		MTLS:            MTLSConfig{Enabled: true, RequireClientCert: true, SANSuffix: "agents.example.net"},
		PolicyProvider:  func() *PolicyEngine { return nil },
		PeerToken:       "peer-secret",
		AllowLoopback:   true,
		BootstrapAdmins: []string{"root"},
	}
	h := Middleware(base, ok)

	cases := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"agent cert reads jobs", mtlsRequest(http.MethodGet, "/v1/jobs", "worker.agents.example.net"), http.StatusForbidden},
		{"agent cert submits job", mtlsRequest(http.MethodPost, "/v1/jobs", "worker.agents.example.net"), http.StatusForbidden},
		{"agent cert seeds policy", mtlsRequest(http.MethodPut, "/v1/policy", "worker.agents.example.net"), http.StatusForbidden},
		{"agent cert replays webhook", mtlsRequest(http.MethodPost, "/v1/admin/webhooks/wh_1/replay", "worker.agents.example.net"), http.StatusForbidden},
		{"agent cert reads webhook deliveries", mtlsRequest(http.MethodGet, "/v1/admin/webhooks/wh_1/deliveries", "worker.agents.example.net"), http.StatusForbidden},
		{"bootstrap admin reads webhook deliveries", mtlsRequest(http.MethodGet, "/v1/admin/webhooks/wh_1/deliveries", "root.agents.example.net"), http.StatusOK},
		{"node cert without allowed_peers", mtlsRequest(http.MethodGet, "/v1/jobs", "node-b"), http.StatusForbidden},
		{"bootstrap admin reads jobs", mtlsRequest(http.MethodGet, "/v1/jobs", "root.agents.example.net"), http.StatusOK},
		{"bootstrap admin seeds policy", mtlsRequest(http.MethodPut, "/v1/policy", "root.agents.example.net"), http.StatusOK},
		{"health stays exempt", mtlsRequest(http.MethodGet, "/v1/health", "worker.agents.example.net"), http.StatusOK},
	}
	for _, c := range cases {
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, c.req)
		if rw.Code != c.want {
			t.Errorf("%s: status = %d, want %d", c.name, rw.Code, c.want)
		}
	}

	loop := httptest.NewRequest(http.MethodPut, "/v1/policy", nil)
	loop.RemoteAddr = "127.0.0.1:5000"
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, loop)
	if rw.Code != http.StatusOK {
		t.Errorf("loopback seed: status = %d, want 200", rw.Code)
	}

	peer := httptest.NewRequest(http.MethodGet, "/v1/jobs", nil)
	peer.RemoteAddr = "198.51.100.2:5000"
	peer.Header.Set(HeaderPeerToken, "peer-secret")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, peer)
	if rw.Code != http.StatusOK {
		t.Errorf("peer token: status = %d, want 200", rw.Code)
	}

	// loopback is refused when allow_loopback is off
	noLoop := base
	noLoop.AllowLoopback = false
	loop = httptest.NewRequest(http.MethodPut, "/v1/policy", nil)
	loop.RemoteAddr = "127.0.0.1:5000"
	rw = httptest.NewRecorder()
	Middleware(noLoop, ok).ServeHTTP(rw, loop)
	if rw.Code != http.StatusUnauthorized {
		t.Errorf("loopback with allow_loopback off: status = %d, want 401", rw.Code)
	}

	// node certificates explicitly allowlisted by mtls allowed_peers keep working
	withPeers := base
	withPeers.MTLS.AllowedPeers = []string{"node-b"}
	rw = httptest.NewRecorder()
	Middleware(withPeers, ok).ServeHTTP(rw, mtlsRequest(http.MethodGet, "/v1/jobs", "node-b"))
	if rw.Code != http.StatusOK {
		t.Errorf("allowlisted node peer: status = %d, want 200", rw.Code)
	}

	// without bootstrap admins an empty policy stays open to authenticated callers, as before
	open := base
	open.BootstrapAdmins = nil
	rw = httptest.NewRecorder()
	Middleware(open, ok).ServeHTTP(rw, mtlsRequest(http.MethodGet, "/v1/jobs", "worker.agents.example.net"))
	if rw.Code != http.StatusOK {
		t.Errorf("no bootstrap admins: status = %d, want 200", rw.Code)
	}

	// auth disabled entirely: open standalone dev mode is unchanged
	rw = httptest.NewRecorder()
	dev := httptest.NewRequest(http.MethodPost, "/v1/jobs", nil)
	dev.RemoteAddr = "198.51.100.9:5000"
	Middleware(MiddlewareConfig{BootstrapAdmins: []string{"root"}}, ok).ServeHTTP(rw, dev)
	if rw.Code != http.StatusOK {
		t.Errorf("auth disabled: status = %d, want 200", rw.Code)
	}

	// once a policy is seeded it governs as usual
	pe, err := ParsePolicy([]byte(`{"nexus":[{"principals":["worker"],"capabilities":["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	seeded := base
	seeded.PolicyProvider = func() *PolicyEngine { return pe }
	rw = httptest.NewRecorder()
	Middleware(seeded, ok).ServeHTTP(rw, mtlsRequest(http.MethodGet, "/v1/jobs", "worker.agents.example.net"))
	if rw.Code != http.StatusOK {
		t.Errorf("seeded policy grants worker: status = %d, want 200", rw.Code)
	}
}
