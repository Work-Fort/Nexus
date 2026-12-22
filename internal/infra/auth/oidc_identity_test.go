// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// testIdP is an OIDC provider that signs tokens for tests.
type testIdP struct {
	t      *testing.T
	issuer string
	signer jose.Signer
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}
	idp := &testIdP{t: t}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.issuer, "jwks_uri": idp.issuer + "/jwks.json"})
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	}))
	t.Cleanup(srv.Close)
	idp.issuer = srv.URL
	idp.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	return idp
}

// principal verifies a token with claims through a verifier using subjectClaim.
func (idp *testIdP) principal(subjectClaim string, claims map[string]any) Principal {
	idp.t.Helper()
	v, err := NewOIDCVerifier(context.Background(), OIDCConfig{Enabled: true, IssuerURL: idp.issuer, Audience: "nexus", SubjectClaim: subjectClaim})
	if err != nil {
		idp.t.Fatal(err)
	}
	now := time.Now().UTC()
	all := map[string]any{"iss": idp.issuer, "aud": "nexus", "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix()}
	for k, val := range claims {
		all[k] = val
	}
	raw, err := jwt.Signed(idp.signer).Claims(all).Serialize()
	if err != nil {
		idp.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	p, err := v.VerifyRequest(context.Background(), req)
	if err != nil {
		idp.t.Fatalf("VerifyRequest: %v", err)
	}
	return p
}

const identityPolicy = `{
	"groups": {"builders": ["build-agent"]},
	"nexus": [
		{"principals": ["build-agent"], "capabilities": ["vm:launch", "vm:exec"]},
		{"principals": ["group:builders"], "capabilities": ["build:submit"]},
		{"principals": ["node-a"], "capabilities": ["drive:create"]},
		{"principals": ["cluster:peers"], "capabilities": ["device:attach"]},
		{"principals": ["oidc:alice"], "capabilities": ["vm:delete"]},
		{"principals": ["bob@example.com", "group:ops"], "capabilities": ["node:admin"]},
	],
}`

func TestOIDCChosenSubjectNeverMatchesAgent(t *testing.T) {
	t.Parallel()
	idp := newTestIdP(t)
	pe, err := ParsePolicy([]byte(identityPolicy))
	if err != nil {
		t.Fatal(err)
	}
	agent := Principal{Subject: "build-agent", AuthMethod: "mtls"}
	if ok, _ := pe.CheckCapability(agent, "vm:launch"); !ok {
		t.Fatal("the agent itself must keep its grant")
	}
	if !RunsIn(agent, "build-agent") {
		t.Fatal("the agent must run in its own VM")
	}

	human := idp.principal("preferred_username", map[string]any{"sub": "u-1", "preferred_username": "build-agent"})
	if human.Subject != "oidc:build-agent" || human.Identity() != "oidc:build-agent" {
		t.Fatalf("chosen subject must be qualified: %+v", human)
	}
	for _, c := range []string{"vm:launch", "vm:exec", "build:submit"} {
		if ok, why := pe.CheckCapability(human, c); ok {
			t.Fatalf("OIDC user named like an agent got its %s: %s", c, why)
		}
	}
	if RunsIn(human, "build-agent") {
		t.Fatal("OIDC user named like an agent must not count as running in its VM")
	}
	if a := pe.VMGrantedAccess(human, "vm:launch"); a.Allows("build-agent", nil) {
		t.Fatal("OIDC user named like an agent must not reach its VMs")
	}

	peerNamed := idp.principal("preferred_username", map[string]any{"sub": "u-2", "preferred_username": "node-a", "groups": []string{"cluster:peers", "system:loopback", "oidc:alice", "peer:node-a"}})
	for _, c := range []string{"drive:create", "device:attach", "vm:delete"} {
		if ok, why := pe.CheckCapability(peerNamed, c); ok {
			t.Fatalf("OIDC user named like a peer (or with reserved groups) got %s: %s", c, why)
		}
	}
	if len(peerNamed.Groups) != 0 {
		t.Fatalf("reserved token groups must be dropped: %v", peerNamed.Groups)
	}

	// Named as an OIDC user, it matches; and runs_as can name it so.
	alice := idp.principal("preferred_username", map[string]any{"sub": "u-3", "preferred_username": "alice"})
	if ok, _ := pe.CheckCapability(alice, "vm:delete"); !ok {
		t.Fatal("oidc:alice rule must match")
	}
	if !RunsIn(alice, "oidc:alice") || RunsIn(alice, "alice") {
		t.Fatal("runs_as matches an OIDC person only as oidc:<subject>")
	}
}

func TestOIDCAssignedSubjectNeverRunsInAgentVM(t *testing.T) {
	t.Parallel()
	idp := newTestIdP(t)
	pe, err := ParsePolicy([]byte(identityPolicy))
	if err != nil {
		t.Fatal(err)
	}
	p := idp.principal("", map[string]any{"sub": "build-agent"})
	if p.Subject != "build-agent" || p.Identity() != "oidc:build-agent" {
		t.Fatalf("provider subject stays bare in Subject: %+v", p)
	}
	if RunsIn(p, "build-agent") {
		t.Fatal("an OIDC subject never runs in a VM by a bare runs_as")
	}
	// The bare form remains accepted (deprecated) for provider-assigned subjects.
	if ok, _ := pe.CheckCapability(p, "vm:launch"); !ok {
		t.Fatal("bare provider subject form must keep working (deprecated)")
	}
}

func TestOIDCEmailNeedsVerification(t *testing.T) {
	t.Parallel()
	idp := newTestIdP(t)
	pe, err := ParsePolicy([]byte(identityPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		verified any
		want     bool
	}{
		{"absent", nil, false},
		{"false", false, false},
		{"string false", "false", false},
		{"true", true, true},
		{"string true", "true", true},
	} {
		claims := map[string]any{"sub": "u-9", "email": "bob@example.com"}
		if tc.verified != nil {
			claims["email_verified"] = tc.verified
		}
		p := idp.principal("", claims)
		if got, _ := pe.CheckCapability(p, "node:admin"); got != tc.want {
			t.Fatalf("%s: email rule matched = %v, want %v (principal %+v)", tc.name, got, tc.want, p)
		}
		if IsBootstrapAdmin([]string{"bob@example.com"}, p) != tc.want {
			t.Fatalf("%s: bootstrap admin by email = %v, want %v", tc.name, !tc.want, tc.want)
		}
	}
}

func TestOIDCHumanRulesKeepMatching(t *testing.T) {
	t.Parallel()
	idp := newTestIdP(t)
	pe, err := ParsePolicy([]byte(identityPolicy))
	if err != nil {
		t.Fatal(err)
	}
	byGroup := idp.principal("", map[string]any{"sub": "u-5", "groups": []string{"ops"}})
	if ok, _ := pe.CheckCapability(byGroup, "node:admin"); !ok {
		t.Fatal("group: rule must keep matching OIDC users")
	}
	byChosenGroup := idp.principal("preferred_username", map[string]any{"sub": "u-6", "preferred_username": "carol", "groups": []string{"ops"}})
	if ok, _ := pe.CheckCapability(byChosenGroup, "node:admin"); !ok {
		t.Fatal("group: rule must keep matching OIDC users with a chosen subject claim")
	}
	jobs := pe.JobAccess(Principal{Subject: "oidc:carol", SubjectClaim: "preferred_username", AuthMethod: "oidc"})
	if jobs.TypedSubject() != "user:carol" {
		t.Fatalf("typed job owner = %q, want user:carol", jobs.TypedSubject())
	}
}

func TestMTLSCertificateNeverNamesOIDCPerson(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(identityPolicy))
	if err != nil {
		t.Fatal(err)
	}
	peer := Principal{Subject: "oidc:alice", PeerID: "oidc:alice", AuthMethod: "mtls"}
	if ok, _ := pe.CheckCapability(peer, "vm:delete"); ok {
		t.Fatal("a certificate must not match an oidc: rule")
	}
}
