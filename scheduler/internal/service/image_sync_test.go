// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type fakeImageMgr struct {
	mu      sync.Mutex
	images  map[string]string
	pulled  []string
	errNext error
}

func newFakeImageMgr() *fakeImageMgr {
	return &fakeImageMgr{images: map[string]string{}}
}

func (f *fakeImageMgr) ListImages(context.Context) ([]domain.ImageInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.ImageInfo, 0, len(f.images))
	for ref := range f.images {
		out = append(out, domain.ImageInfo{Ref: ref, ID: "sha256:1111", SizeBytes: int64(len(f.images[ref]))})
	}
	return out, nil
}

func (f *fakeImageMgr) InspectImage(_ context.Context, ref string) (domain.ImageInfo, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.images[ref]
	if !ok {
		return domain.ImageInfo{}, false, nil
	}
	return domain.ImageInfo{Ref: ref, ID: "sha256:1111", SizeBytes: int64(len(p))}, true, nil
}

func (f *fakeImageMgr) PullImage(_ context.Context, ref string) (domain.ImagePullResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errNext != nil {
		err := f.errNext
		f.errNext = nil
		return domain.ImagePullResult{}, err
	}
	f.pulled = append(f.pulled, ref)
	f.images[ref] = "OCI:" + ref
	return domain.ImagePullResult{Ref: ref, ID: "sha256:pulled", Source: "registry", PulledAt: time.Now().UTC()}, nil
}

func (f *fakeImageMgr) ExportImage(_ context.Context, ref string, w io.Writer) error {
	f.mu.Lock()
	p, ok := f.images[ref]
	f.mu.Unlock()
	if !ok {
		return fmt.Errorf("missing %s: %w", ref, domain.ErrNotFound)
	}
	_, err := io.WriteString(w, p)
	return err
}

func (f *fakeImageMgr) ImportImage(_ context.Context, r io.Reader) (domain.ImagePullResult, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	payload := string(b)
	ref := strings.TrimPrefix(payload, "OCI:")
	f.mu.Lock()
	f.images[ref] = payload
	f.mu.Unlock()
	return domain.ImagePullResult{Ref: ref, ID: "sha256:imported", Source: "import", PulledAt: time.Now().UTC()}, nil
}

func newImageService(t *testing.T, machineName string, clusterLinks []domain.ClusterPair, peers map[string]string) (*service.Service, *fakeImageMgr, domain.Store) {
	t.Helper()
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	mgr := newFakeImageMgr()
	var cl *domain.ClusterSettings
	if len(clusterLinks) > 0 {
		cl = &domain.ClusterSettings{Self: machineName, Links: clusterLinks}
	}
	svc, _ := service.New(service.Config{
		MachineName: machineName,
		Policy:      &domain.Policy{Cluster: cl},
	}, service.Deps{
		Store:    st,
		Images:   mgr,
		PeerURLs: peers,
	})
	return svc, mgr, st
}

func TestServicePullAndAsyncTasks(t *testing.T) {
	svc, _, _ := newImageService(t, "node-a", nil, nil)
	ctx := context.Background()

	res, err := svc.PullImage(ctx, "ghcr.io/gufo-org/toolboxes/gufo-runtime:0.41.0")
	if err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	if res.Source != "registry" || res.ID != "sha256:pulled" {
		t.Fatalf("unexpected pull result: %+v", res)
	}

	task, err := svc.StartPullImage(context.Background(), "ghcr.io/example/async:1.0")
	if err != nil {
		t.Fatalf("StartPullImage: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := svc.GetImageTask(task.ID)
		if ok && got.Status == "done" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("async image pull task did not complete in time")
}

func TestServicePeerImageSyncAndClusterLinks(t *testing.T) {
	peerMgr := newFakeImageMgr()
	peerMgr.images["llamacpp-hip:rdma"] = "OCI:llamacpp-hip:rdma"

	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/images/export" {
			http.NotFound(w, r)
			return
		}
		ref := r.URL.Query().Get("ref")
		if err := peerMgr.ExportImage(r.Context(), ref, w); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer peerSrv.Close()

	pu, _ := url.Parse(peerSrv.URL)
	_, port, _ := strings.Cut(pu.Host, ":")
	links := []domain.ClusterPair{{
		Machines: [2]string{"node-b", "node-a"},
		Links: []domain.ClusterLink{{
			Name:      "fast-link",
			Addresses: [2]string{"127.0.0.1", "127.0.0.2"},
		}},
	}}
	svc, localMgr, _ := newImageService(t, "node-a", links, map[string]string{
		"node-b": "http://mgmt.invalid:" + port,
	})

	ctx := context.Background()
	resolved, err := svc.ResolvePeerImageURL(ctx, "node-b", "fast-link")
	if err != nil {
		t.Fatalf("ResolvePeerImageURL: %v", err)
	}
	if resolved != "http://127.0.0.1:"+port {
		t.Fatalf("resolved = %q, want link address %s", resolved, "http://127.0.0.1:"+port)
	}

	synced, err := svc.SyncImageFromPeer(ctx, "node-b", "llamacpp-hip:rdma", "fast-link")
	if err != nil {
		t.Fatalf("SyncImageFromPeer: %v", err)
	}
	if synced.Source != "peer:node-b" || synced.Ref != "llamacpp-hip:rdma" {
		t.Fatalf("unexpected sync result: %+v", synced)
	}
	if _, ok, _ := localMgr.InspectImage(ctx, "llamacpp-hip:rdma"); !ok {
		t.Fatal("synced image not found in local store")
	}

	if _, err := svc.SyncImageFromPeer(ctx, "node-b", "missing:tag", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing image sync err = %v, want ErrNotFound", err)
	}
	if _, err := svc.ResolvePeerImageURL(ctx, "node-b", "unknown-link"); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("unknown link err = %v, want ErrValidation", err)
	}

	rawLinks, _ := json.Marshal([]domain.ClusterPair{{
		Machines: [2]string{"node-a", "node-b"},
		Links:    []domain.ClusterLink{{Name: "db-link", Addresses: [2]string{"10.0.0.1", "127.0.0.1"}}},
	}})
	_ = svc.PutConfigSection(ctx, domain.ConfigSectionClusterLinks, rawLinks)
	resolvedDB, err := svc.ResolvePeerImageURL(ctx, "node-b", "db-link")
	if err != nil || resolvedDB != "http://127.0.0.1:"+port {
		t.Fatalf("DB cluster_links resolve = %q, %v", resolvedDB, err)
	}
}
