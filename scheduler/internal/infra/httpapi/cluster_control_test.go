// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/caches"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/interactive"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func TestClusterControlRoutes(t *testing.T) {
	dir := t.TempDir()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}

	gossip := consensus.NewObservationalStore()
	away := &interactive.AwayController{
		Config: rootdomain.InteractiveNodeConfig{
			TotalMemoryGiB:      128,
			DesktopReserveGiB:   32,
			TotalCores:          32,
			DesktopReserveCores: 8,
			AwayReclaimGiB:      16,
		},
		CgroupRoot:    filepath.Join(dir, "cgroup"),
		DesktopCgroup: "user.slice",
		SlicePath:     filepath.Join(dir, "nexus.slice"),
	}
	goCache := caches.NewGoCacheServer(filepath.Join(dir, "gocache"))

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{
		MachineName:   "node-a",
		Policy:        testkit.Policy(1),
		BaselineSHA:   sha,
		BaselineSlots: 4,
		BaselineNCtx:  204800,
		ResultsRoot:   dir,
		IdlePoll:      time.Second,
	}, service.Deps{
		Store:   store,
		Machine: mach,
		Log:     log,
		Gossip:  gossip,
		Away:    away,
	})

	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	httpapi.RegisterClusterControl(mux, svc, nil, gossip, goCache)
	httpapi.RegisterStorageReceive(mux, storage.ReceiveHandler([]string{dir}, func(_ context.Context, _ string, r io.Reader) error {
		_, err := io.ReadAll(r)
		return err
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// 1. Node status & away/back.
	resp, err := http.Post(srv.URL+"/v1/node/away", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/node/away: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	// 2. Taints + cordon + drain.
	resp, err = http.Post(srv.URL+"/v1/node/taints", "application/json", strings.NewReader(`{"taints":[{"key":"maint","effect":"NoExecute"}]}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/node/taints: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	resp, err = http.Post(srv.URL+"/v1/node/drain", "application/json", strings.NewReader(`{"candidates":[{"job_id":"j1","preemptible":true}]}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/node/drain: status=%v err=%v", respStatus(resp), err)
	}
	var drainOut service.DrainPlan
	if err := json.NewDecoder(resp.Body).Decode(&drainOut); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !drainOut.Cordoned || len(drainOut.EvictImmediate) != 1 || drainOut.EvictImmediate[0] != "j1" {
		t.Fatalf("unexpected drain response: %+v", drainOut)
	}

	// 3. Schedule preview.
	prevBody := `{"request":{"job_id":"j2","memory_gib":8},"nodes":[{"name":"node-a","capacity_gib":64}]}`
	resp, err = http.Post(srv.URL+"/v1/cluster/schedule-preview", "application/json", strings.NewReader(prevBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/cluster/schedule-preview: status=%v err=%v", respStatus(resp), err)
	}
	var dec domain.ScheduleDecision
	_ = json.NewDecoder(resp.Body).Decode(&dec)
	_ = resp.Body.Close()
	if dec.Action != domain.ActionWait {
		t.Fatalf("expected wait for cordoned node-a, got %+v", dec)
	}

	// 4. Build group plan + inspect.
	grpBody := `{"group_id":"g1","owner":"ci","repo_url":"https://example.com/r.git","commit":"deadbeef","toolchain_image":"alpine","tasks":[{"name":"unit","nexus":{"shards":2}}]}`
	resp, err = http.Post(srv.URL+"/v1/build-groups/plan", "application/json", strings.NewReader(grpBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/build-groups/plan: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(srv.URL + "/v1/build-groups/g1")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/build-groups/g1: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	// 5. Gossip merge & readback.
	resp, err = http.Get(srv.URL + "/v1/gossip/state")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/gossip/state: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	// 6. GoCache HTTP route PUT/GET.
	actID := strings.Repeat("a", 64)
	outID := strings.Repeat("b", 64)
	putReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, srv.URL+"/v1/cache/"+actID, bytes.NewReader([]byte("cached-bytes")))
	putReq.Header.Set("X-GoCache-Output-ID", outID)
	resp, err = http.DefaultClient.Do(putReq)
	if err != nil || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent) {
		t.Fatalf("PUT /v1/cache: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	// 7. NFS status + replication receive endpoint.
	resp, err = http.Get(srv.URL + "/v1/storage/nfs")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/storage/nfs: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	resp, err = http.Post(srv.URL+"/v1/storage/receive?dest="+filepath.Join(dir, "repl"), "application/octet-stream", strings.NewReader("stream"))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/storage/receive: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()
}

func respStatus(r *http.Response) int {
	if r == nil {
		return 0
	}
	return r.StatusCode
}
