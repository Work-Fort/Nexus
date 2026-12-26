// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestOIDCVerifier_DiscoveryAndJWTValidation(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}

	var issuerURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                issuerURL,
				"jwks_uri":                              issuerURL + "/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	issuerURL = srv.URL

	verifier, err := NewOIDCVerifier(context.Background(), OIDCConfig{
		Enabled:   true,
		IssuerURL: issuerURL,
		Audience:  "nexus-api",
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier: %v", err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(claims map[string]any) string {
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	now := time.Now().UTC()
	goodTok := sign(map[string]any{
		"iss":            issuerURL,
		"aud":            "nexus-api",
		"sub":            "user-1",
		"email":          "alice@example.com",
		"email_verified": true,
		"groups":         []string{"platform-admins"},
		"iat":            now.Add(-time.Minute).Unix(),
		"exp":            now.Add(10 * time.Minute).Unix(),
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	req.Header.Set("Authorization", "Bearer "+goodTok)
	p, err := verifier.VerifyRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("VerifyRequest valid token: %v", err)
	}
	if p.Subject != "user-1" || p.Email != "alice@example.com" || p.AuthMethod != "oidc" || len(p.Groups) != 1 || p.Groups[0] != "platform-admins" {
		t.Fatalf("unexpected OIDC principal: %+v", p)
	}

	// Expired token must fail.
	expTok := sign(map[string]any{
		"iss": issuerURL, "aud": "nexus-api", "sub": "user-1",
		"iat": now.Add(-20 * time.Minute).Unix(),
		"exp": now.Add(-5 * time.Minute).Unix(),
	})
	expReq := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	expReq.Header.Set("Authorization", "Bearer "+expTok)
	if _, err := verifier.VerifyRequest(context.Background(), expReq); err == nil {
		t.Fatal("expected expired JWT to be rejected")
	}

	// Wrong audience must fail.
	audTok := sign(map[string]any{
		"iss": issuerURL, "aud": "other-service", "sub": "user-1",
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	audReq := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	audReq.Header.Set("Authorization", "Bearer "+audTok)
	if _, err := verifier.VerifyRequest(context.Background(), audReq); err == nil {
		t.Fatal("expected wrong audience JWT to be rejected")
	}
}

func generateTestCAAndCert(t *testing.T, dir string) (caFile, srvCertFile, srvKeyFile, cliCertFile, cliKeyFile, rogueCertFile, rogueKeyFile string) {
	t.Helper()
	writeCert := func(prefix string, tmpl, parent *x509.Certificate, pub any, signKey any, priv *rsa.PrivateKey) (string, string) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signKey)
		if err != nil {
			t.Fatal(err)
		}
		keyBytes := x509.MarshalPKCS1PrivateKey(priv)
		cp := filepath.Join(dir, prefix+".crt")
		kp := filepath.Join(dir, prefix+".key")
		_ = os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		_ = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyBytes}), 0o600)
		return cp, kp
	}

	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caFile, _ = writeCert("ca", caTmpl, caTmpl, &caKey.PublicKey, caKey, caKey)

	mkLeaf := func(prefix, cn string, ips []net.IP, signer *x509.Certificate, signerKey *rsa.PrivateKey) (string, string) {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			IPAddresses:  ips,
			DNSNames:     []string{"localhost", cn},
		}
		return writeCert(prefix, tmpl, signer, &k.PublicKey, signerKey, k)
	}

	srvCertFile, srvKeyFile = mkLeaf("srv", "node1", []net.IP{net.ParseIP("127.0.0.1")}, caTmpl, caKey)
	cliCertFile, cliKeyFile = mkLeaf("cli", "peer-alpha", []net.IP{net.ParseIP("127.0.0.1")}, caTmpl, caKey)

	rogueKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rogueCA := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "rogue-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	rogueCertFile, rogueKeyFile = mkLeaf("rogue", "rogue-peer", nil, rogueCA, rogueKey)
	return
}

func TestMTLS_HandshakeAllowedPeersAndMiddleware(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	caFile, srvCert, srvKey, cliCert, cliKey, rogueCert, rogueKey := generateTestCAAndCert(t, dir)

	srvTLS, err := ServerTLSConfig(MTLSConfig{
		Enabled:           true,
		CAFile:            caFile,
		CertFile:          srvCert,
		KeyFile:           srvKey,
		RequireClientCert: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	policy, err := ParsePolicy([]byte(`{
		// HuJSON comments and trailing commas supported
		"groups": {
			"group:peers": ["peer:peer-alpha",],
		},
		"acls": [
			{"action": "allow", "src": ["group:peers"], "methods": ["POST"], "paths": ["/v1/raft/*"]},
			{"action": "deny", "src": ["*"], "methods": ["*"], "paths": ["*"]},
		],
	}`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}

	h := Middleware(MiddlewareConfig{
		MTLS:          MTLSConfig{Enabled: true, AllowedPeers: []string{"peer-alpha"}},
		Policy:        policy,
		AllowLoopback: false,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(p)
	}))

	srv := httptest.NewUnstartedServer(h)
	// Serve srvTLS exactly as the daemon does (ServeTLS keeps GetCertificate in charge);
	// httptest's StartTLS would add its own static certificate.
	srv.Listener = tls.NewListener(srv.Listener, srvTLS)
	srv.Start()
	defer srv.Close()
	srvURL := "https://" + srv.Listener.Addr().String()

	// Trusted client cert can reach /v1/raft/msg -> 200 OK with PeerID.
	cliTLS, err := ClientTLSConfig(MTLSConfig{Enabled: true, CAFile: caFile, CertFile: cliCert, KeyFile: cliKey})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cliTLS}}
	resp, err := client.Post(srvURL+"/v1/raft/msg", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS trusted peer /v1/raft/msg: status=%v err=%v", respStatus(resp), err)
	}
	var gotP Principal
	_ = json.NewDecoder(resp.Body).Decode(&gotP)
	_ = resp.Body.Close()
	if gotP.AuthMethod != "mtls" || gotP.PeerID != "peer-alpha" {
		t.Fatalf("unexpected mTLS principal: %+v", gotP)
	}

	// Policy denies trusted mTLS peer on non-Raft path -> 403 Forbidden.
	resp, err = client.Get(srvURL + "/v1/vms")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for peer on /v1/vms, got status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	// Untrusted client cert fails TLS handshake.
	roguePair, _ := tls.LoadX509KeyPair(rogueCert, rogueKey)
	badClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      cliTLS.RootCAs,
		Certificates: []tls.Certificate{roguePair},
	}}}
	if _, err := badClient.Post(srvURL+"/v1/raft/msg", "application/json", nil); err == nil {
		t.Fatal("expected rogue client certificate TLS handshake to fail")
	}

	// Exempt /healthz works even without client certificate policy blocking.
	resp, err = client.Get(srvURL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz exempt check failed: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()
}

func TestPolicyEngine_HuJSONAndValidation(t *testing.T) {
	t.Parallel()
	_, err := ParsePolicy([]byte(`{"acls":[]}`))
	if err == nil {
		t.Fatal("expected empty acls error")
	}
	_, err = ParsePolicy([]byte(`{"acls":[{"action":"maybe","src":["*"],"methods":["GET"],"paths":["*"]}]}`))
	if err == nil {
		t.Fatal("expected invalid action error")
	}

	pe, err := ParsePolicy([]byte(`{
		// Operator group mapping
		"groups": {
			"group:ops": ["alice@example.com"],
		},
		"acls": [
			{"action": "deny", "src": ["*"], "methods": ["DELETE"], "paths": ["/v1/cluster/*"]},
			{"action": "allow", "src": ["group:ops"], "methods": ["GET", "POST"], "paths": ["/v1/vms/*", "/v1/cluster/state"]},
		],
	}`))
	if err != nil {
		t.Fatal(err)
	}
	alice := Principal{Subject: "u1", Email: "alice@example.com", AuthMethod: "oidc"}
	if ok, _ := pe.Evaluate(alice, "DELETE", "/v1/cluster/members/n1"); ok {
		t.Fatal("expected first-match deny on DELETE /v1/cluster/members/n1")
	}
	if ok, _ := pe.Evaluate(alice, "POST", "/v1/vms/123/start"); !ok {
		t.Fatal("expected group:ops allow on POST /v1/vms/123/start")
	}
	if ok, _ := pe.Evaluate(alice, "POST", "/v1/queue/pause"); ok {
		t.Fatal("expected default deny on unmatched path")
	}
}

func TestMiddleware_LoopbackAndOIDCEndToEnd(t *testing.T) {
	t.Parallel()
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}
	var issuerURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuerURL, "jwks_uri": issuerURL + "/jwks.json"})
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	}))
	defer idp.Close()
	issuerURL = idp.URL

	verifier, err := NewOIDCVerifier(context.Background(), OIDCConfig{Enabled: true, IssuerURL: issuerURL, Audience: "nexus"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParsePolicy([]byte(`{
		"acls": [
			{"action": "allow", "src": ["system:loopback", "admins"], "methods": ["*"], "paths": ["*"]},
			{"action": "allow", "src": ["viewers"], "methods": ["GET"], "paths": ["/v1/*"]},
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	h := Middleware(MiddlewareConfig{OIDC: verifier, Policy: policy, AllowLoopback: true}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Non-loopback without token -> 401.
	req := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback unauthed status = %d, want 401", rw.Code)
	}

	// Loopback without Authorization -> allowed.
	lbReq := httptest.NewRequest(http.MethodPost, "/v1/vms", nil)
	lbReq.RemoteAddr = "127.0.0.1:4567"
	lbRW := httptest.NewRecorder()
	h.ServeHTTP(lbRW, lbReq)
	if lbRW.Code != http.StatusOK {
		t.Fatalf("loopback status = %d, want 200", lbRW.Code)
	}

	// OIDC viewer GET allowed, POST denied -> 403.
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	now := time.Now().UTC()
	tok, _ := jwt.Signed(signer).Claims(map[string]any{
		"iss": issuerURL, "aud": "nexus", "sub": "bob", "groups": []string{"viewers"},
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	}).Serialize()

	vGet := httptest.NewRequest(http.MethodGet, "/v1/vms", nil)
	vGet.RemoteAddr = "203.0.113.10:12345"
	vGet.Header.Set("Authorization", "Bearer "+tok)
	vGetRW := httptest.NewRecorder()
	h.ServeHTTP(vGetRW, vGet)
	if vGetRW.Code != http.StatusOK {
		t.Fatalf("viewer GET status = %d, want 200", vGetRW.Code)
	}

	vPost := httptest.NewRequest(http.MethodPost, "/v1/vms", nil)
	vPost.RemoteAddr = "203.0.113.10:12345"
	vPost.Header.Set("Authorization", "Bearer "+tok)
	vPostRW := httptest.NewRecorder()
	h.ServeHTTP(vPostRW, vPost)
	if vPostRW.Code != http.StatusForbidden {
		t.Fatalf("viewer POST status = %d, want 403", vPostRW.Code)
	}
}

func respStatus(r *http.Response) int {
	if r == nil {
		return 0
	}
	return r.StatusCode
}
