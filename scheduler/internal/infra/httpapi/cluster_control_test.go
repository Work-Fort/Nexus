// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	lendCtrl := &interactive.LendController{
		Config: rootdomain.InteractiveNodeConfig{
			TotalMemoryGiB:      128,
			DesktopReserveGiB:   32,
			TotalCores:          32,
			DesktopReserveCores: 8,
			LendMemoryGiB:       16,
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
		Lend:    lendCtrl,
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

	// 1. Node status & lend/reclaim.
	resp, err := http.Post(srv.URL+"/v1/node/lend", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/node/lend: status=%v err=%v", respStatus(resp), err)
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

	// 5b. Effective cluster links with live RDMA health.
	resp, err = http.Get(srv.URL + "/v1/cluster/links")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/cluster/links: status=%v err=%v", respStatus(resp), err)
	}
	var linksBody map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&linksBody); err != nil {
		t.Fatalf("decode /v1/cluster/links: %v", err)
	}
	_ = resp.Body.Close()
	if _, ok := linksBody["observations"]; !ok {
		t.Fatalf("/v1/cluster/links has no observations: %v", linksBody)
	}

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

func TestClusterStateAndMembersEndpoints(t *testing.T) {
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

	rn, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:            "lead",
		Role:          consensus.RoleVoter,
		Peers:         []consensus.PeerConfig{{ID: "lead", Addr: "http://127.0.0.1:8377", Role: consensus.RoleVoter}},
		DBPath:        filepath.Join(dir, "raft.db"),
		UseClusterFSM: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rn.Close() })

	svc, _ := service.New(service.Config{
		MachineName:   "lead",
		Policy:        testkit.Policy(1),
		BaselineSHA:   sha,
		BaselineSlots: 4,
		BaselineNCtx:  204800,
		ResultsRoot:   dir,
		IdlePoll:      time.Second,
	}, service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler), Raft: rn})

	mux := http.NewServeMux()
	httpapi.RegisterClusterControl(mux, svc, rn, nil, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Calling add member before election returns 409 Conflict (not cluster leader).
	resp, err := http.Post(srv.URL+"/v1/cluster/members", "application/json", strings.NewReader(`{"id":"n2","addr":"http://127.0.0.1:8388","role":"non_voter"}`))
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("POST /v1/cluster/members before election: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	// Elect lead and add/remove a learner through the HTTP API.
	won, err := rn.StartElection(context.Background())
	if err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	if _, err := rn.Propose(context.Background(), consensus.CoordinationCommand{Op: consensus.OpSetCordon, NodeID: "lead", Cordoned: true}); err != nil {
		t.Fatal(err)
	}

	resp, err = http.Get(srv.URL + "/v1/cluster/state")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/cluster/state: status=%v err=%v", respStatus(resp), err)
	}
	var state consensus.ClusterStateSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(state.Nodes) != 1 || state.Nodes[0].ID != "lead" || !state.Nodes[0].Cordoned {
		t.Fatalf("unexpected /v1/cluster/state: %+v", state)
	}

	resp, err = http.Post(srv.URL+"/v1/cluster/members", "application/json", strings.NewReader(`{"id":"n2","addr":"http://127.0.0.1:8388","role":"non_voter"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/cluster/members on leader: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()
	if len(rn.Peers()) != 2 {
		t.Fatalf("expected 2 peers after POST /v1/cluster/members, got %+v", rn.Peers())
	}

	delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, srv.URL+"/v1/cluster/members/n2", nil)
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /v1/cluster/members/n2: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()
	if len(rn.Peers()) != 1 {
		t.Fatalf("expected 1 peer after DELETE /v1/cluster/members/n2, got %+v", rn.Peers())
	}
}

func TestLeaderForward_FollowerToLeader(t *testing.T) {
	dir := t.TempDir()

	muxLead := http.NewServeMux()
	srvLead := httptest.NewServer(muxLead)
	defer srvLead.Close()

	muxFol := http.NewServeMux()
	srvFol := httptest.NewServer(muxFol)
	defer srvFol.Close()

	peers := []consensus.PeerConfig{
		{ID: "lead", Addr: srvLead.URL, Role: consensus.RoleVoter},
		{ID: "fol", Addr: srvFol.URL, Role: consensus.RoleVoter},
	}

	mkNode := func(id string, mux *http.ServeMux) *consensus.RaftNode {
		rn, err := consensus.NewRaftNode(consensus.RaftConfig{
			ID:            id,
			Role:          consensus.RoleVoter,
			Peers:         peers,
			DBPath:        filepath.Join(dir, id+".db"),
			UseClusterFSM: true,
			Transport:     &consensus.HTTPTransport{Client: &http.Client{Timeout: 3 * time.Second}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })

		store, err := sqlite.Open("")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })

		subDir := t.TempDir()
		base, sha := testkit.Baseline(t)
		_ = os.WriteFile(filepath.Join(subDir, "gufo.container"), []byte(base), 0o600)
		mach, _ := machine.NewFake(subDir)
		svc, _ := service.New(service.Config{
			MachineName: id, Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
			ResultsRoot: subDir, IdlePoll: time.Second,
		}, service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler), Raft: rn})
		httpapi.RegisterClusterControl(mux, svc, rn, nil, nil)
		return rn
	}

	rnLead := mkNode("lead", muxLead)
	rnFol := mkNode("fol", muxFol)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		t := time.NewTicker(40 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rnLead.Tick(ctx)
				rnFol.Tick(ctx)
			}
		}
	}()

	won, err := rnLead.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("rnLead StartElection = (%v, %v)", won, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, addr, _ := rnFol.LeaderAddr()
		if addr == srvLead.URL || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// POST /v1/cluster/sync to follower forwards to leader and commits to ClusterFSM.
	syncBody := `{"op":"set_kv","key":"leader-fwd","payload":{"ok":true}}`
	resp, err := http.Post(srvFol.URL+"/v1/cluster/sync", "application/json", strings.NewReader(syncBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("forwarded POST /v1/cluster/sync: status=%v err=%v", respStatus(resp), err)
	}
	if got := resp.Header.Get(httpapi.HeaderForwardedTo); got != srvLead.URL {
		t.Fatalf("X-Nexus-Forwarded-To = %q, want %q", got, srvLead.URL)
	}
	_ = resp.Body.Close()

	val, ok, err := rnLead.ClusterFSM().KV("leader-fwd")
	if err != nil || !ok || len(val) == 0 {
		t.Fatalf("leader FSM KV(leader-fwd) = (%s, %v, %v)", val, ok, err)
	}

	// Pre-set HeaderForwardedBy simulates already-forwarded hop and must return 409 instead of looping.
	loopReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srvFol.URL+"/v1/cluster/sync", strings.NewReader(syncBody))
	loopReq.Header.Set("Content-Type", "application/json")
	loopReq.Header.Set(httpapi.HeaderForwardedBy, "other-node")
	resp, err = http.DefaultClient.Do(loopReq)
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("loop-guarded follower sync: status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()
}

type stubHealthChecker struct{ err error }

func (s stubHealthChecker) Ping(context.Context) error { return s.err }

func TestHandleLeaderHealth_StandaloneAndUnhealthy(t *testing.T) {
	subDir := t.TempDir()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	base, sha := testkit.Baseline(t)
	_ = os.WriteFile(filepath.Join(subDir, "gufo.container"), []byte(base), 0o600)
	mach, _ := machine.NewFake(subDir)
	svc, _ := service.New(service.Config{
		MachineName: "standalone", Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: subDir, IdlePoll: time.Second,
	}, service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler)})

	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")

	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/v1/health/leader", nil))
	if rw.Code != http.StatusOK {
		t.Fatalf("standalone GET /v1/health/leader status = %d, want 200", rw.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rw.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "standalone" || body["leader"] != true {
		t.Fatalf("standalone body = %+v", body)
	}

	unhealthyMux := http.NewServeMux()
	httpapi.Register(unhealthyMux, svc, stubHealthChecker{err: errors.New("db down")}, "test")
	rwFail := httptest.NewRecorder()
	unhealthyMux.ServeHTTP(rwFail, httptest.NewRequest(http.MethodGet, "/v1/health/leader", nil))
	if rwFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy GET /v1/health/leader status = %d, want 503", rwFail.Code)
	}
}

func TestHandleLeaderHealth_RaftLeaderVsFollower(t *testing.T) {
	dir := t.TempDir()

	muxLead := http.NewServeMux()
	srvLead := httptest.NewServer(muxLead)
	defer srvLead.Close()

	muxFol := http.NewServeMux()
	srvFol := httptest.NewServer(muxFol)
	defer srvFol.Close()

	peers := []consensus.PeerConfig{
		{ID: "lead", Addr: srvLead.URL, Role: consensus.RoleVoter},
		{ID: "fol", Addr: srvFol.URL, Role: consensus.RoleVoter},
	}

	mkNode := func(id string, mux *http.ServeMux) *consensus.RaftNode {
		rn, err := consensus.NewRaftNode(consensus.RaftConfig{
			ID:            id,
			Role:          consensus.RoleVoter,
			Peers:         peers,
			DBPath:        filepath.Join(dir, id+".db"),
			UseClusterFSM: true,
			Transport:     &consensus.HTTPTransport{Client: &http.Client{Timeout: 3 * time.Second}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })

		store, err := sqlite.Open("")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })

		subDir := t.TempDir()
		base, sha := testkit.Baseline(t)
		_ = os.WriteFile(filepath.Join(subDir, "gufo.container"), []byte(base), 0o600)
		mach, _ := machine.NewFake(subDir)
		svc, _ := service.New(service.Config{
			MachineName: id, Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
			ResultsRoot: subDir, IdlePoll: time.Second,
		}, service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler), Raft: rn})
		httpapi.Register(mux, svc, store, "test")
		httpapi.RegisterClusterControl(mux, svc, rn, nil, nil)
		return rn
	}

	rnLead := mkNode("lead", muxLead)
	rnFol := mkNode("fol", muxFol)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		tick := time.NewTicker(40 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				rnLead.Tick(ctx)
				rnFol.Tick(ctx)
			}
		}
	}()

	won, err := rnLead.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("rnLead StartElection = (%v, %v)", won, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, addr, _ := rnFol.LeaderAddr()
		if addr == srvLead.URL || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Leader returns 200 on GET and HEAD.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, _ := http.NewRequestWithContext(ctx, method, srvLead.URL+"/v1/health/leader", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("leader %s /v1/health/leader: status=%v err=%v", method, respStatus(resp), err)
		}
		if method == http.MethodGet {
			var body map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["status"] != "leader" || body["leader"] != true {
				t.Fatalf("leader body = %+v", body)
			}
		}
		_ = resp.Body.Close()
	}

	// Follower returns 503 on GET and HEAD.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, _ := http.NewRequestWithContext(ctx, method, srvFol.URL+"/v1/health/leader", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("follower %s /v1/health/leader: status=%v err=%v", method, respStatus(resp), err)
		}
		if method == http.MethodGet {
			var body map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["status"] != "standby" || body["leader"] != false {
				t.Fatalf("follower body = %+v", body)
			}
		}
		_ = resp.Body.Close()
	}
}
