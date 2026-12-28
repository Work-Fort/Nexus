// SPDX-License-Identifier: Apache-2.0

package registryauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// receiver is a synthetic TLS endpoint recording what each request carried.
type receiver struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []seen
}

type seen struct {
	auth, cookie string
	clientCert   bool
}

func newReceiver(t *testing.T, h http.HandlerFunc) *receiver {
	t.Helper()
	r := &receiver{}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.got = append(r.got, seen{
			auth:       req.Header.Get("Authorization"),
			cookie:     req.Header.Get("Cookie"),
			clientCert: req.TLS != nil && len(req.TLS.PeerCertificates) > 0,
		})
		r.mu.Unlock()
		if h != nil {
			h(w, req)
			return
		}
		_, _ = w.Write([]byte("blob"))
	}))
	r.srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) port() string {
	_, p, _ := net.SplitHostPort(r.srv.Listener.Addr().String())
	return p
}

func (r *receiver) requests() []seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seen(nil), r.got...)
}

// writeCA writes the receivers' (shared httptest) certificate as a CA bundle.
func writeCA(t *testing.T, dir string, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(dir, "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeClientCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nexus-test-client"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cp, kp := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cp, kp
}

// loopback makes every host name dial 127.0.0.1 on the URL's port, so the
// test can use distinct names (the httptest certificate covers example.com
// and *.example.com).
func loopback(a *Auth) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	a.credRT.(*http.Transport).DialContext = dial
	a.storeRT.(*http.Transport).DialContext = dial
}

func TestRedirectToOtherOriginIsCredentialFree(t *testing.T) {
	cases := []struct {
		name, registryHost, storageHost string
		samePort                        bool
	}{
		// Go's default redirect policy keeps Authorization for subdomains.
		{name: "subdomain", registryHost: "example.com", storageHost: "blobs.example.com"},
		{name: "sibling", registryHost: "registry.example.com", storageHost: "storage.example.com"},
		{name: "changed port", registryHost: "registry.example.com", storageHost: "registry.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			storage := newReceiver(t, nil)
			storageURL := fmt.Sprintf("https://%s:%s/bucket/blob?X-Amz-Signature=sig", tc.storageHost, storage.port())
			registry := newReceiver(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, storageURL, http.StatusTemporaryRedirect)
			})
			certFile, keyFile := writeClientCert(t, dir)
			regHostPort := tc.registryHost + ":" + registry.port()
			a, err := New(Config{
				CAFile:      writeCA(t, dir, registry.srv),
				CertFile:    certFile,
				KeyFile:     keyFile,
				Credentials: map[string]UserPass{regHostPort: {Username: "u", Password: "p"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			loopback(a)

			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+regHostPort+"/v2/app/blobs/sha256:x", nil)
			req.SetBasicAuth("u", "p")
			req.Header.Set("Cookie", "session=1")
			resp, err := a.HTTPClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}

			reg := registry.requests()
			if len(reg) != 1 || reg[0].auth == "" || !reg[0].clientCert {
				t.Fatalf("registry should get credentials and client cert: %+v", reg)
			}
			st := storage.requests()
			if len(st) != 1 {
				t.Fatalf("storage requests = %d", len(st))
			}
			if st[0].auth != "" || st[0].cookie != "" || st[0].clientCert {
				t.Fatalf("storage got credentials: %+v", st[0])
			}
		})
	}
}

func TestUntrustedChallengeRealmRefusedFailClosed(t *testing.T) {
	dir := t.TempDir()
	other := newReceiver(t, nil)
	certFile, keyFile := writeClientCert(t, dir)
	a, err := New(Config{
		CAFile: writeCA(t, dir, other.srv), CertFile: certFile, KeyFile: keyFile,
		TrustedOrigins: []string{"registry.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loopback(a)
	// A token realm outside the trusted set (e.g. named by a registry's
	// WWW-Authenticate challenge) is refused with credentials on the request,
	// and never contacted.
	req, _ := http.NewRequest(http.MethodGet, "https://auth.example.com:"+other.port()+"/token", nil)
	req.SetBasicAuth("u", "p")
	resp, err := a.HTTPClient().Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected a fail-closed refusal")
	}
	if !errors.Is(err, ErrUntrustedOrigin) {
		t.Fatalf("err = %v, want ErrUntrustedOrigin", err)
	}
	if got := other.requests(); len(got) != 0 {
		t.Fatalf("untrusted realm was contacted: %+v", got)
	}
	// Without credentials (anonymous token fetch) the untrusted origin is
	// reached through the credential-free transport.
	req, _ = http.NewRequest(http.MethodGet, "https://auth.example.com:"+other.port()+"/token", nil)
	resp, err = a.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := other.requests(); len(got) != 1 || got[0].auth != "" || got[0].clientCert {
		t.Fatalf("anonymous request to untrusted origin: %+v", got)
	}
}

func TestRedirectBetweenTrustedRegistriesStripsCredentials(t *testing.T) {
	dir := t.TempDir()
	regB := newReceiver(t, nil)
	regA := newReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://b.example.com:"+regB.port()+"/v2/app/blobs/sha256:x", http.StatusTemporaryRedirect)
	})
	a, err := New(Config{
		CAFile: writeCA(t, dir, regA.srv),
		Credentials: map[string]UserPass{
			"a.example.com:" + regA.port(): {Username: "ua", Password: "pa"},
			"b.example.com:" + regB.port(): {Username: "ub", Password: "pb"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	loopback(a)
	req, _ := http.NewRequest(http.MethodGet, "https://a.example.com:"+regA.port()+"/v2/app/blobs/sha256:x", nil)
	req.SetBasicAuth("ua", "pa")
	req.Header.Set("Cookie", "session=a")
	resp, err := a.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := regA.requests(); len(got) != 1 || got[0].auth == "" {
		t.Fatalf("registry A should get its credentials: %+v", got)
	}
	got := regB.requests()
	if len(got) != 1 {
		t.Fatalf("registry B requests = %d", len(got))
	}
	if got[0].auth != "" || got[0].cookie != "" {
		t.Fatalf("registry A's credentials leaked to registry B: %+v", got[0])
	}
}

func TestCredentialsMatchExplicitDefaultPort(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.json")
	body := fmt.Sprintf(`{"auths":{"https://factory.example.com:443":{"auth":%q}}}`,
		base64.StdEncoding.EncodeToString([]byte("robot:s3cret")))
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{AuthFile: p, Credentials: map[string]UserPass{"Static.Example.com": {Username: "s", Password: "t"}}})
	if err != nil {
		t.Fatal(err)
	}
	host := RegistryHost("factory.example.com/ns/app:v1")
	if u, pw, _ := a.Credentials(host); u != "robot" || pw != "s3cret" {
		t.Fatalf("host:443 entry did not match %s: got %q %q", host, u, pw)
	}
	if u, pw, _ := a.Credentials("factory.example.com:443"); u != "robot" || pw != "s3cret" {
		t.Fatalf("explicit port lookup: got %q %q", u, pw)
	}
	if u, _, _ := a.Credentials("static.example.com:443"); u != "s" {
		t.Fatalf("static credential lookup: got %q", u)
	}
	if !a.PrivateImage("factory.example.com/proj-a/app@sha256:abc") || a.PrivateImage("docker.io/library/alpine:3") {
		t.Fatal("PrivateImage classification is wrong")
	}
}

func TestRedirectToPlainHTTPRefused(t *testing.T) {
	a, err := New(Config{TrustedOrigins: []string{"registry.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	prev := &http.Request{URL: mustURL(t, "https://registry.example.com/v2/x/blobs/y")}
	next := &http.Request{URL: mustURL(t, "http://storage.example.com/b"), Header: http.Header{}}
	if err := a.CheckRedirect(next, []*http.Request{prev}); err == nil {
		t.Fatal("expected refusal")
	}
}

func TestOriginMatchingIsExact(t *testing.T) {
	a, err := New(Config{TrustedOrigins: []string{"registry.example.com", "http://localhost:5000", "https://realm.example.com:8443"}})
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		"https://registry.example.com/v2/":      true,
		"https://REGISTRY.example.com:443/v2/":  true,
		"https://registry.example.com:444/v2/":  false,
		"http://registry.example.com/v2/":       false,
		"https://x.registry.example.com/v2/":    false,
		"https://example.com/v2/":               false,
		"https://registry.example.com.evil/v2/": false,
		"http://localhost:5000/v2/":             true,
		"https://realm.example.com:8443/token":  true,
		"https://realm.example.com/token":       false,
	} {
		if got := a.Trusted(mustURL(t, raw)); got != want {
			t.Errorf("Trusted(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestAuthFileAndCredentials(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.json")
	body := fmt.Sprintf(`{"auths":{"https://factory.example.com":{"auth":%q},"tok.example.com:5000":{"identitytoken":"rt"}}}`,
		base64.StdEncoding.EncodeToString([]byte("robot:s3cret")))
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{AuthFile: p})
	if err != nil {
		t.Fatal(err)
	}
	if u, pw, _ := a.Credentials("factory.example.com"); u != "robot" || pw != "s3cret" {
		t.Fatalf("got %q %q", u, pw)
	}
	if u, pw, _ := a.Credentials("tok.example.com:5000"); u != "" || pw != "rt" {
		t.Fatalf("identity token: got %q %q", u, pw)
	}
	if u, pw, _ := a.Credentials("registry-1.docker.io"); u != "" || pw != "" {
		t.Fatal("untrusted host got credentials")
	}
	if !a.TrustedHost("factory.example.com") || a.TrustedHost("docker.io") {
		t.Fatal("trust derived from auth file is wrong")
	}
}

func TestRegistryHost(t *testing.T) {
	for ref, want := range map[string]string{
		"library/valkey:8":                      "docker.io",
		"valkey":                                "docker.io",
		"docker.io/library/postgres@sha256:abc": "docker.io",
		"factory.example.com/team/app:1":        "factory.example.com",
		"localhost:5000/app":                    "localhost:5000",
		"localhost/app":                         "localhost",
	} {
		if got := RegistryHost(ref); got != want {
			t.Errorf("RegistryHost(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestResolverAuthenticatesAgainstTrustedRegistry(t *testing.T) {
	dir := t.TempDir()
	const dgst = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	var registry *receiver
	registry = newReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="factory"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if u, p, ok := r.BasicAuth(); !ok || u != "u" || p != "p" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", dgst)
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
	})
	host := "factory.example.com:" + registry.port()
	a, err := New(Config{
		CAFile:      writeCA(t, dir, registry.srv),
		Credentials: map[string]UserPass{host: {Username: "u", Password: "p"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	loopback(a)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, desc, err := a.Resolver(ctx).Resolve(ctx, host+"/team/app:1")
	if err != nil {
		t.Fatal(err)
	}
	if desc.Digest.String() != dgst {
		t.Fatalf("digest %s", desc.Digest)
	}
	sawAuth := false
	for _, r := range registry.requests() {
		if strings.HasPrefix(r.auth, "Basic ") {
			sawAuth = true
		}
	}
	if !sawAuth {
		t.Fatal("resolver never sent credentials")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// Trusting a registry without credentials (an auth file removed while
// credentials are rotated or rolled back) still classifies its images as
// private: copies of them may stay in the node's image cache.
func TestPrivateImageWithoutAuthFile(t *testing.T) {
	for _, origin := range []string{"factory.example.com", "https://factory.example.com"} {
		rc := Config{TrustedOrigins: []string{origin}}
		if !rc.Enabled() {
			t.Fatalf("%s: trusted origins alone do not enable registry auth", origin)
		}
		a, err := New(rc)
		if err != nil {
			t.Fatalf("%s: %v", origin, err)
		}
		if !a.PrivateImage("factory.example.com/proj-a/app:1") {
			t.Errorf("%s: trusted registry image not private", origin)
		}
		if a.PrivateImage("docker.io/library/alpine:3") || a.PrivateImage("alpine:3") {
			t.Errorf("%s: public image classified private", origin)
		}
	}
}
