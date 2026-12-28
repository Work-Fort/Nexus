// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func vmArchive(t *testing.T, manifests ...string) string {
	t.Helper()
	var out bytes.Buffer
	zw, _ := zstd.NewWriter(&out)
	tw := tar.NewWriter(zw)
	add := func(name, data string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, data); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range manifests {
		add("manifest.json", m)
		add("image.tar", "image")
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The peer may be too old to know vm:privileged, and can't know the caller, so
// this daemon decides about the VMs that a proxied request creates.
func TestPeerProxyNeedsPrivileged(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["launcher", "full", "scoped"], "capabilities": ["vm:launch"]},
		{"principals": ["full"], "capabilities": ["vm:privileged"]},
		{"principals": ["scoped"], "capabilities": ["vm:privileged"], "vm_scope": {"owner": "self"}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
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

	const plain = `{"vm":{"name":"a","image":"b"}}`
	for _, tc := range []struct {
		name, path, body string
		want             int // for a caller without vm:privileged for every VM
	}{
		{"plain", "/v1/vms", `{"name":"a"}`, 200},
		{"init on Kata", "/v1/vms", `{"name":"a","init":true,"runtime":"io.containerd.kata.v2"}`, 200},
		{"init on runc", "/v1/vms", `{"name":"a","init":true,"runtime":"io.containerd.runc.v2"}`, 403},
		{"init on an unknown default", "/v1/vms", `{"name":"a","init":true}`, 403},
		{"init in capitals", "/v1/vms", `{"name":"a","init":false,"INIT":true}`, 403},
		{"template on Kata", "/v1/vms", `{"name":"a","template":"t","runtime":"io.containerd.kata.v2"}`, 200},
		{"template on runc", "/v1/vms", `{"name":"a","template":"t","runtime":"io.containerd.runc.v2"}`, 403},
		{"template on an unknown default", "/v1/vms", `{"name":"a","init":false,"template":"t"}`, 403},
		{"blank template", "/v1/vms", `{"name":"a","template":" "}`, 403},
		{"empty template", "/v1/vms", `{"name":"a","template":""}`, 200},
		{"trailing slash", "/v1/vms/", `{"name":"a","init":true}`, 403},
		{"nested", "/v1/vms", `{"name":"a","nested_containers":true,"runtime":"io.containerd.kata.v2"}`, 403},
		{"not JSON", "/v1/vms", `name: a`, 400},
		{"import", "/v1/vms/import", vmArchive(t, plain), 200},
		{"import init on Kata", "/v1/vms/import", vmArchive(t, `{"vm":{"init":true,"runtime":"io.containerd.kata.v2"}}`), 200},
		{"import init", "/v1/vms/import", vmArchive(t, `{"vm":{"init":true}}`), 403},
		{"import nested", "/v1/vms/import", vmArchive(t, `{"vm":{"nested_containers":true,"runtime":"io.containerd.kata.v2"}}`), 403},
		{"import with a second manifest", "/v1/vms/import", vmArchive(t, plain, `{"vm":{"init":true}}`), 403},
		{"import of something else", "/v1/vms/import", "no archive", 400},
	} {
		for _, as := range []string{"launcher", "scoped", "full"} {
			want := tc.want
			if as == "full" {
				want = 200 // up to the peer
			}
			mu.Lock()
			got = nil
			mu.Unlock()
			req, err := http.NewRequest("POST", front.URL+"/v1/peers/p"+tc.path, bytes.NewReader([]byte(tc.body)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("As", as)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			rb, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s as %s: %d, want %d: %s", tc.name, as, resp.StatusCode, want, rb)
			}
			mu.Lock()
			seen := append([]string(nil), got...)
			mu.Unlock()
			got := seen
			if want == 200 && (len(got) != 1 || got[0] != tc.body) || want != 200 && len(got) != 0 {
				t.Errorf("%s as %s: the peer got %q", tc.name, as, got)
			}
		}
	}
}
