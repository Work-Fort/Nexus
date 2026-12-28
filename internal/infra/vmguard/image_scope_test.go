// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// privateHost classifies images of one registry host as private.
type privateHost string

func (h privateHost) PrivateImage(ref string) bool { return strings.HasPrefix(ref, string(h)+"/") }

const (
	privImage  = "registry.example/team/app:1"
	otherImage = "registry.example/other/app:1"
	pubImage   = "docker.io/library/alpine:3"
)

func exportArchive(t *testing.T, images ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, image := range images {
		raw, _ := json.Marshal(map[string]any{"vm": map[string]any{"image": image, "runtime": "io.containerd.kata.v2"}})
		if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(raw))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A forwarded request runs on the peer as this host, which no image_scope
// limits, so the caller's image_scope over private images is applied before
// it is forwarded.
func TestForwardedPrivateImageNeedsCoveringImageScope(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["unscoped", "scoped", "wrong"], "capabilities": ["vm:launch", "vm:privileged"]},
		{"principals": ["scoped"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["registry.example/team/*"]}},
		{"principals": ["wrong"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["registry.example/nope"]}},
		{"principals": ["lean"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["registry.example/team/app"]}},
		{"principals": ["admin"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sent []string
	vmImage := map[string]string{"priv": privImage, "pub": pubImage}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, r.Method+" "+r.URL.Path)
		mu.Unlock()
		ref := strings.TrimPrefix(r.URL.Path, "/v1/vms/")
		image, ok := vmImage[ref]
		if r.Method != http.MethodGet || !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": ref, "name": ref, "tags": []string{},
			"image": image, "runtime": "io.containerd.kata.v2"})
	}))
	defer peer.Close()

	type request struct {
		name, method, path string
		body               func(image string) []byte
		lookup             bool // the image is the one of the VM in the path
	}
	jsonBody := func(image string) []byte {
		raw, _ := json.Marshal(map[string]any{"name": "x", "image": image, "runtime": "io.containerd.kata.v2"})
		return raw
	}
	archive := func(image string) []byte { return exportArchive(t, pubImage, image) }
	requests := []request{
		{"create", http.MethodPost, "/v1/vms", jsonBody, false},
		{"keyed create", http.MethodPost, "/v1/keyed/vms", jsonBody, false},
		{"update image", http.MethodPut, "/v1/vms/pub/image", jsonBody, false},
		{"import", http.MethodPost, "/v1/vms/import", archive, false},
		{"clone", http.MethodPost, "/v1/vms/%s/snapshots/s1/clone", nil, true},
		{"migrate", http.MethodPost, "/v1/vms/%s/migrate", nil, true},
	}
	authorize := func(t *testing.T, c Caller, rq request, image string) (*Refusal, []byte) {
		t.Helper()
		path := rq.path
		var body io.Reader
		if rq.lookup {
			ref := "pub"
			if image == privImage {
				ref = "priv"
			}
			path = strings.Replace(path, "%s", ref, 1)
		} else {
			body = bytes.NewReader(rq.body(image))
		}
		r := httptest.NewRequest(rq.method, path, body)
		_, refusal := Authorize(r, c, Peer{URL: peer.URL}, path)
		var forwarded []byte
		if refusal == nil && r.Body != nil {
			forwarded, _ = io.ReadAll(r.Body)
		}
		return refusal, forwarded
	}
	caller := func(who, method string) Caller {
		return Caller{Principal: auth.Principal{Subject: who, AuthMethod: method}, Policy: pe, ImagePull: privateHost("registry.example")}
	}

	for _, rq := range requests {
		t.Run(rq.name, func(t *testing.T) {
			for _, who := range []string{"unscoped", "wrong"} {
				mu.Lock()
				sent = nil
				mu.Unlock()
				refusal, _ := authorize(t, caller(who, "apikey"), rq, privImage)
				if refusal == nil || refusal.Status != http.StatusForbidden {
					t.Errorf("%s: private image forwarded: %+v", who, refusal)
				}
				mu.Lock()
				for _, s := range sent {
					if !rq.lookup || !strings.HasPrefix(s, "GET /v1/vms/") {
						t.Errorf("%s: sent %s before refusing", who, s)
					}
				}
				mu.Unlock()
				if refusal, _ := authorize(t, caller(who, "apikey"), rq, pubImage); refusal != nil {
					t.Errorf("%s: public image refused %+v", who, refusal)
				}
			}
			// lean has no vm:privileged, so the body is checked for it twice.
			for _, c := range []Caller{caller("scoped", "apikey"), caller("lean", "apikey"), caller("admin", "apikey"), caller("loopback", "loopback")} {
				refusal, forwarded := authorize(t, c, rq, privImage)
				if refusal != nil {
					t.Errorf("%s/%s: refused %+v", c.Principal.Subject, c.Principal.AuthMethod, refusal)
				}
				// The checked body is the one forwarded, read once and intact.
				if !rq.lookup && !bytes.Equal(forwarded, rq.body(privImage)) && rq.name != "import" {
					t.Errorf("%s: forwarded body changed: %q", c.Principal.Subject, forwarded)
				}
				if rq.name == "import" && len(forwarded) == 0 {
					t.Errorf("%s: archive not forwarded", c.Principal.Subject)
				}
			}
			// Without a classifier no image is private.
			c := caller("unscoped", "apikey")
			c.ImagePull = nil
			if refusal, _ := authorize(t, c, rq, privImage); refusal != nil {
				t.Errorf("no classifier: refused %+v", refusal)
			}
		})
	}
}

// One manifest naming a private image outside the scope refuses the import,
// whichever manifest it is.
func TestForwardedImportChecksEveryManifest(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["scoped"], "capabilities": ["vm:launch", "image:import"], "image_scope": {"repositories": ["registry.example/team/*"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := Caller{Principal: auth.Principal{Subject: "scoped", AuthMethod: "apikey"}, Policy: pe, ImagePull: privateHost("registry.example")}
	for _, images := range [][]string{{otherImage, privImage}, {privImage, otherImage}} {
		r := httptest.NewRequest(http.MethodPost, "/v1/vms/import", bytes.NewReader(exportArchive(t, images...)))
		if _, refusal := Authorize(r, c, Peer{}, "/v1/vms/import"); refusal == nil || refusal.Status != http.StatusForbidden {
			t.Errorf("%v: forwarded: %+v", images, refusal)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/vms/import", bytes.NewReader(exportArchive(t, privImage, pubImage)))
	if _, refusal := Authorize(r, c, Peer{}, "/v1/vms/import"); refusal != nil {
		t.Errorf("covered archive refused %+v", refusal)
	}
}
