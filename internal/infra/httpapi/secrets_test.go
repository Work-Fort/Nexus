// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// memSecretFS is a SecretFS that keeps the files in memory.
type memSecretFS struct {
	mu    sync.Mutex
	files map[string][]domain.SecretFile
}

func (m *memSecretFS) Setup(_ context.Context, id string, files []domain.SecretFile) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// The files are wiped once Setup returns: keep a copy.
	cp := make([]domain.SecretFile, len(files))
	for i, f := range files {
		f.Content = append(domain.SecretContent(nil), f.Content...)
		cp[i] = f
	}
	m.files[id] = cp
	return "/secrets/" + id, nil
}

func (m *memSecretFS) Teardown(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, id)
	return nil
}

func (m *memSecretFS) Inspect(string) ([]domain.SecretInfo, bool) { return nil, false }
func (m *memSecretFS) List() ([]string, error)                    { return nil, nil }

func (m *memSecretFS) content(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var parts []string
	for _, f := range m.files[id] {
		parts = append(parts, f.Name+"="+string(f.Content.Bytes()))
	}
	return strings.Join(parts, ",")
}

func TestSecretFilesAPI(t *testing.T) {
	fs := &memSecretFS{files: map[string][]domain.SecretFile{}}
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithSecretFS(fs))
	health := app.NewHealthService()
	health.Start(context.Background())
	h := httpapi.NewHandler(svc, health)

	const canary = "api-secret-canary-91d2"
	b64 := base64.StdEncoding.EncodeToString([]byte(canary))
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "sec-vm", "image": "alpine:latest", "runtime": "io.containerd.runc.v2",
		"secret_files":            []map[string]any{{"name": "token", "content_b64": b64, "mode": 0o440, "uid": 1000, "gid": 1001}},
		"secret_files_on_restart": "keep",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	createdBody := rec.Body.String()
	var created struct {
		ID      string              `json:"id"`
		Secrets []domain.SecretInfo `json:"secrets"`
		Labels  map[string]string   `json:"labels"`
	}
	decodeJSON(t, rec, &created)
	if len(created.Secrets) != 1 || created.Secrets[0] != (domain.SecretInfo{Name: "token", Mode: 0o440, UID: 1000, GID: 1001}) || created.Labels != nil {
		t.Fatalf("created = %+v", created)
	}
	for _, body := range []string{createdBody, doRequest(h, "GET", "/v1/vms/sec-vm", nil).Body.String(), doRequest(h, "GET", "/v1/vms", nil).Body.String()} {
		if strings.Contains(body, canary) || strings.Contains(body, b64) || !strings.Contains(body, `"secrets":[{"name":"token"`) {
			t.Fatalf("response: %s", body)
		}
	}

	// A JSON null body is no body.
	if rec := doRequest(h, "POST", "/v1/vms/sec-vm/start", map[string]any(nil)); rec.Code != http.StatusNoContent {
		t.Fatalf("start status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := fs.content(created.ID); got != "token="+canary {
		t.Fatalf("delivered %q", got)
	}
	if rec := doRequest(h, "POST", "/v1/vms/sec-vm/stop", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("stop status = %d: %s", rec.Code, rec.Body.String())
	}
	if body := doRequest(h, "GET", "/v1/vms/sec-vm", nil).Body.String(); !strings.Contains(body, `"secrets":[]`) || strings.Contains(body, "labels") {
		t.Fatalf("after stop: %s", body)
	}
	rec = doRequest(h, "POST", "/v1/vms/sec-vm/start", map[string]any{
		"secret_files": []map[string]any{{"name": "cap", "content_b64": base64.StdEncoding.EncodeToString([]byte("v2"))}},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("start with secret files = %d: %s", rec.Code, rec.Body.String())
	}
	if got := fs.content(created.ID); got != "cap=v2" {
		t.Fatalf("delivered %q", got)
	}

	if rec := doRequest(h, "POST", "/v1/vms/sec-vm/start", map[string]any{"secret_files_on_restart": "never"}); rec.Code < 400 || rec.Code >= 500 {
		t.Errorf("bad secret_files_on_restart: %d", rec.Code)
	}
	for name, file := range map[string]map[string]any{
		"bad base64": {"name": "a", "content_b64": "%%%"},
		"bad name":   {"name": "../a", "content_b64": ""},
		"bad mode":   {"name": "a", "content_b64": "", "mode": 0o4755},
	} {
		rec := doRequest(h, "POST", "/v1/vms", map[string]any{
			"name": "bad-vm", "image": "alpine:latest", "runtime": "io.containerd.runc.v2",
			"secret_files": []map[string]any{file},
		})
		if rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("%s: status %d: %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestSecretFilesAPIDisabled(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "sec-vm", "image": "alpine:latest", "runtime": "io.containerd.runc.v2",
		"secret_files": []map[string]any{{"name": "token", "content_b64": "eA=="}},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nexus-secrets") {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
}
