// SPDX-License-Identifier: Apache-2.0

package registryauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const anonToken = "anon-token"

// publicRegistry simulates a public registry that serves public images only
// after an anonymous Bearer token exchange (401 WWW-Authenticate: Bearer
// realm=...), and redirects blob GETs to object storage on another origin.
type publicRegistry struct {
	registry, realm, storage *receiver
	host                     string // registry host:port
	blob                     []byte
	blobDigest               digest.Digest
	manifestDigest           digest.Digest
}

func newPublicRegistry(t *testing.T) *publicRegistry {
	t.Helper()
	p := &publicRegistry{blob: []byte("public-layer")}
	p.blobDigest = digest.FromBytes(p.blob)
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`,
		ocispec.MediaTypeImageManifest, p.blobDigest, len(p.blob)))
	p.manifestDigest = digest.FromBytes(manifest)
	p.storage = newReceiver(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(p.blob) })
	p.realm = newReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"token":%q,"expires_in":300}`, anonToken)
	})
	p.registry = newReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+anonToken {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://auth.example.com:%s/token",service="registry.example.com",scope="repository:library/app:pull"`, p.realm.port()))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.Contains(r.URL.Path, "/manifests/"):
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			w.Header().Set("Docker-Content-Digest", p.manifestDigest.String())
			w.Header().Set("Content-Length", fmt.Sprint(len(manifest)))
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(manifest)
			}
		case strings.Contains(r.URL.Path, "/blobs/"):
			http.Redirect(w, r, fmt.Sprintf("https://cdn.example.com:%s/blob?X-Amz-Signature=sig", p.storage.port()), http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	p.host = "public.example.com:" + p.registry.port()
	return p
}

// check asserts no Nexus credentials or client certificate reached any
// origin, the registry only ever got the anonymous Bearer token, and the
// blob redirect target got no Authorization.
func (p *publicRegistry) check(t *testing.T) {
	t.Helper()
	sawBearer := false
	for _, r := range p.registry.requests() {
		if r.clientCert || r.cookie != "" || (r.auth != "" && r.auth != "Bearer "+anonToken) {
			t.Fatalf("registry got credentials: %+v", r)
		}
		sawBearer = sawBearer || r.auth != ""
	}
	if !sawBearer {
		t.Fatal("registry never got the anonymous Bearer token")
	}
	realm := p.realm.requests()
	if len(realm) == 0 {
		t.Fatal("token realm was never contacted")
	}
	for _, r := range realm {
		if r.auth != "" || r.cookie != "" || r.clientCert {
			t.Fatalf("token realm got credentials: %+v", r)
		}
	}
	st := p.storage.requests()
	if len(st) != 1 {
		t.Fatalf("storage requests = %d, want 1", len(st))
	}
	if st[0].auth != "" || st[0].cookie != "" || st[0].clientCert {
		t.Fatalf("blob redirect target got credentials: %+v", st[0])
	}
}

func TestResolverAnonymousBearerPullFromPublicRegistry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hostsDir bool
	}{{name: "default hosts"}, {name: "hosts dir", hostsDir: true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := newPublicRegistry(t)
			certFile, keyFile := writeClientCert(t, dir)
			cfg := Config{
				CAFile: writeCA(t, dir, p.registry.srv), CertFile: certFile, KeyFile: keyFile,
				Credentials: map[string]UserPass{"private.example.com": {Username: "u", Password: "p"}},
			}
			if tc.hostsDir {
				cfg.HostsDir = t.TempDir()
			}
			a, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			loopback(a)
			ref := p.host + "/library/app:1"
			if a.PrivateImage(ref) {
				t.Fatal("public image classified private")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r := a.Resolver(ctx)
			name, desc, err := r.Resolve(ctx, ref)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if desc.Digest != p.manifestDigest {
				t.Fatalf("digest %s", desc.Digest)
			}
			f, err := r.Fetcher(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			rc, err := f.Fetch(ctx, ocispec.Descriptor{MediaType: "application/octet-stream", Digest: p.blobDigest, Size: int64(len(p.blob))})
			if err != nil {
				t.Fatalf("Fetch blob: %v", err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || string(got) != string(p.blob) {
				t.Fatalf("blob %q, %v", got, err)
			}
			p.check(t)
		})
	}
}

func TestAnonymousClientRefusesNonBearerCredentials(t *testing.T) {
	dir := t.TempDir()
	other := newReceiver(t, nil)
	certFile, keyFile := writeClientCert(t, dir)
	a, err := New(Config{CAFile: writeCA(t, dir, other.srv), CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	loopback(a)
	url := "https://public.example.com:" + other.port() + "/v2/"
	for name, set := range map[string]func(h http.Header){
		"basic":               func(h http.Header) { h.Set("Authorization", "Basic dTpw") },
		"empty bearer":        func(h http.Header) { h.Set("Authorization", "Bearer ") },
		"cookie":              func(h http.Header) { h.Set("Authorization", "Bearer t"); h.Set("Cookie", "s=1") },
		"proxy authorization": func(h http.Header) { h.Set("Proxy-Authorization", "Basic dTpw") },
	} {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		set(req.Header)
		resp, err := a.AnonymousHTTPClient().Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("%s: expected refusal", name)
		}
		if !errors.Is(err, ErrUntrustedOrigin) {
			t.Fatalf("%s: err = %v, want ErrUntrustedOrigin", name, err)
		}
	}
	if got := other.requests(); len(got) != 0 {
		t.Fatalf("refused requests reached the origin: %+v", got)
	}
	// An anonymous Bearer token is allowed, without the client certificate.
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer t")
	resp, err := a.AnonymousHTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := other.requests(); len(got) != 1 || got[0].auth != "Bearer t" || got[0].clientCert {
		t.Fatalf("anonymous Bearer request: %+v", got)
	}
	// The credentialed client still refuses even a Bearer token to an
	// untrusted origin.
	req, _ = http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer t")
	if resp, err := a.HTTPClient().Do(req); !errors.Is(err, ErrUntrustedOrigin) {
		if err == nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("HTTPClient err = %v, want ErrUntrustedOrigin", err)
	}
}
