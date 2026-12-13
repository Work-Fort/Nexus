// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func reqWithLeaf(cn string, dns ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}
	return r
}

func TestExtractMTLSPrincipal_SANSuffix(t *testing.T) {
	const suffix = "agents.example.net"
	cases := []struct {
		name    string
		cfg     MTLSConfig
		req     *http.Request
		ok      bool
		subject string
		peer    bool
	}{
		{"agent by DNS SAN and CN", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("agent-flow-claude.agents.example.net", "agent-flow-claude.agents.example.net"), true, "agent-flow-claude", false},
		{"agent by DNS SAN only", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("", "service-flow.agents.example.net"), true, "service-flow", false},
		{"agent by CN only", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("service-flow.agents.example.net"), true, "service-flow", false},
		{"leading dot and case in suffix", MTLSConfig{SANSuffix: ".Agents.Example.Net."}, reqWithLeaf("x", "Agent-A.agents.example.net"), true, "agent-a", false},
		{"agent ignores allowed_peers", MTLSConfig{SANSuffix: suffix, AllowedPeers: []string{"node1"}}, reqWithLeaf("agent-a.agents.example.net"), true, "agent-a", false},
		{"node peer without suffix", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("node1", "node1"), true, "node1", true},
		{"node peer checked against allowed_peers", MTLSConfig{SANSuffix: suffix, AllowedPeers: []string{"node1"}}, reqWithLeaf("node2"), false, "", false},
		{"multi-label principal rejected, not a peer", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("node1", "evil.x.agents.example.net"), false, "", false},
		{"bare suffix rejected", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("agents.example.net"), false, "", false},
		{"look-alike suffix is not an agent", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("a.evilagents.example.net"), true, "a.evilagents.example.net", true},
		{"valid then malformed SAN rejected", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("", "agent-a.agents.example.net", "x.y.agents.example.net"), false, "", false},
		{"malformed then valid SAN rejected", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("", "x.y.agents.example.net", "agent-a.agents.example.net"), false, "", false},
		{"valid SAN with bare-suffix CN rejected", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("agents.example.net", "agent-a.agents.example.net"), false, "", false},
		{"two agent SANs rejected", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("", "agent-a.agents.example.net", "agent-b.agents.example.net"), false, "", false},
		{"agent SAN with another agent CN rejected", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("agent-b.agents.example.net", "agent-a.agents.example.net"), false, "", false},
		{"same agent twice", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("Agent-A.agents.example.net", "agent-a.agents.example.net", "agent-a.agents.example.net."), true, "agent-a", false},
		{"agent SAN with unsuffixed CN", MTLSConfig{SANSuffix: suffix}, reqWithLeaf("Agent A", "agent-a.agents.example.net"), true, "agent-a", false},
		{"no suffix configured keeps peer behaviour", MTLSConfig{}, reqWithLeaf("agent-a.agents.example.net"), true, "agent-a.agents.example.net", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ExtractMTLSPrincipalWithConfig(tc.req, tc.cfg)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, tc.ok, p)
			}
			if !ok {
				return
			}
			isPeer := slices.Contains(p.Groups, "cluster:peers")
			if p.Subject != tc.subject || isPeer != tc.peer || p.AuthMethod != "mtls" || (p.PeerID != "") != tc.peer {
				t.Fatalf("principal = %+v, want subject %q peer %v", p, tc.subject, tc.peer)
			}
		})
	}
}

// Agent certificates are matched by policy under their bare principal name.
func TestMiddleware_MTLSAgentPrincipalPolicy(t *testing.T) {
	policy, err := ParsePolicy([]byte(`{
		"acls": [
			{"action": "allow", "src": ["agent-flow-claude"], "methods": ["GET"], "paths": ["/v1/vms"]},
			{"action": "deny", "src": ["*"], "methods": ["*"], "paths": ["*"]},
		],
	}`))
	if err != nil {
		t.Fatal(err)
	}
	h := Middleware(MiddlewareConfig{
		MTLS:   MTLSConfig{Enabled: true, SANSuffix: "agents.example.net"},
		Policy: policy,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(p)
	}))
	for _, tc := range []struct {
		cn   string
		want int
	}{
		{"agent-flow-claude.agents.example.net", http.StatusOK},
		{"agent-other.agents.example.net", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, reqWithLeaf(tc.cn, tc.cn))
		if rec.Code != tc.want {
			t.Fatalf("%s: status %d, want %d (%s)", tc.cn, rec.Code, tc.want, rec.Body.String())
		}
	}
}
