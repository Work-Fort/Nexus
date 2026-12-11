// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type stubImageMgr struct {
	mu     sync.Mutex
	images map[string]string
}

func (f *stubImageMgr) ListImages(context.Context) ([]domain.ImageInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.ImageInfo, 0, len(f.images))
	for ref, data := range f.images {
		out = append(out, domain.ImageInfo{Ref: ref, ID: "sha256:aaa", SizeBytes: int64(len(data))})
	}
	return out, nil
}

func (f *stubImageMgr) InspectImage(_ context.Context, ref string) (domain.ImageInfo, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.images[ref]
	if !ok {
		return domain.ImageInfo{}, false, nil
	}
	return domain.ImageInfo{Ref: ref, ID: "sha256:aaa", SizeBytes: int64(len(data))}, true, nil
}

func (f *stubImageMgr) PullImage(_ context.Context, ref string) (domain.ImagePullResult, error) {
	f.mu.Lock()
	f.images[ref] = "OCI:" + ref
	f.mu.Unlock()
	return domain.ImagePullResult{Ref: ref, ID: "sha256:aaa", Source: "registry", PulledAt: time.Now().UTC()}, nil
}

func (f *stubImageMgr) ExportImage(_ context.Context, ref string, w io.Writer) error {
	f.mu.Lock()
	data, ok := f.images[ref]
	f.mu.Unlock()
	if !ok {
		return fmt.Errorf("missing %s: %w", ref, domain.ErrNotFound)
	}
	_, err := io.WriteString(w, data)
	return err
}

func (f *stubImageMgr) ImportImage(_ context.Context, r io.Reader) (domain.ImagePullResult, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	s := string(b)
	ref := strings.TrimPrefix(s, "OCI:")
	f.mu.Lock()
	f.images[ref] = s
	f.mu.Unlock()
	return domain.ImagePullResult{Ref: ref, ID: "sha256:imp", Source: "import", PulledAt: time.Now().UTC()}, nil
}

func newImageHTTPMux(t *testing.T, peers map[string]string) (*http.ServeMux, *stubImageMgr) {
	t.Helper()
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	mgr := &stubImageMgr{images: map[string]string{}}
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store:    st,
		Images:   mgr,
		PeerURLs: peers,
	})
	mux := http.NewServeMux()
	httpapi.RegisterClusterControl(mux, svc, nil, nil, nil)
	return mux, mgr
}

func TestImagesHTTPRoutes(t *testing.T) {
	peerMux, peerMgr := newImageHTTPMux(t, nil)
	peerMgr.images["local/rdma:v1"] = "OCI:local/rdma:v1"
	peerSrv := httptest.NewServer(peerMux)
	defer peerSrv.Close()

	mux, _ := newImageHTTPMux(t, map[string]string{"peer-a": peerSrv.URL})

	// 1. Pull image
	req := httptest.NewRequest(http.MethodPost, "/v1/images/pull", strings.NewReader(`{"ref":"ghcr.io/example/runtime:0.41.0"}`))
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("pull status = %d: %s", rw.Code, rw.Body.String())
	}

	// 2. Async pull
	req = httptest.NewRequest(http.MethodPost, "/v1/images/pull", strings.NewReader(`{"ref":"ghcr.io/example/bg:1","async":true}`))
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusAccepted {
		t.Fatalf("async pull status = %d: %s", rw.Code, rw.Body.String())
	}
	var task domain.ImageTask
	_ = json.Unmarshal(rw.Body.Bytes(), &task)
	if task.ID == "" {
		t.Fatalf("missing task ID: %s", rw.Body.String())
	}

	// 3. Peer sync over HTTP export/import
	req = httptest.NewRequest(http.MethodPost, "/v1/images/sync", strings.NewReader(`{"ref":"local/rdma:v1","peer":"peer-a"}`))
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"source":"peer:peer-a"`) {
		t.Fatalf("sync status = %d: %s", rw.Code, rw.Body.String())
	}

	// 4. List images shows both
	req = httptest.NewRequest(http.MethodGet, "/v1/images", nil)
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "local/rdma:v1") {
		t.Fatalf("list status = %d: %s", rw.Code, rw.Body.String())
	}

	// 5. Export missing image returns 404 JSON (not 200)
	req = httptest.NewRequest(http.MethodGet, "/v1/images/export?ref=absent:latest", nil)
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusNotFound {
		t.Fatalf("missing export status = %d: %s", rw.Code, rw.Body.String())
	}

	// 6. Export invalid ref returns 422
	req = httptest.NewRequest(http.MethodGet, "/v1/images/export?ref=--bad", nil)
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad export ref status = %d: %s", rw.Code, rw.Body.String())
	}

	// 7. Import stream
	req = httptest.NewRequest(http.MethodPost, "/v1/images/import", bytes.NewBufferString("OCI:imported/img:2"))
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "imported/img:2") {
		t.Fatalf("import status = %d: %s", rw.Code, rw.Body.String())
	}
	_ = errors.New("")
}
