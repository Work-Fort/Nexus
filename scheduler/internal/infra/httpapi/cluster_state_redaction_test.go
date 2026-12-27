// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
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

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// Replicated remote-device ownership rows (device keys, sessions, projection revisions,
// tombstones) are private coordination state: GET /v1/cluster/state never shows them.
func TestClusterState_OmitsRemoteDeviceOwnership(t *testing.T) {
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
		MachineName: "lead", Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4,
		BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second,
	}, service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler), Raft: rn})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if won, err := rn.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	propose := func(op consensus.CoordinationOp, payload any) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		if err := rn.ProposeChecked(ctx, consensus.CoordinationCommand{Op: op, NodeID: "lead", Payload: raw, RequestID: consensus.NewRequestID()}); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	propose(consensus.OpUpsertNode, consensus.ClusterNodeRecord{ID: "lead", Role: consensus.RoleVoter})
	propose(consensus.OpClaimRemoteDevice, consensus.RemoteDeviceClaim{
		DeviceKey: "secret-device-key", DeviceID: "rd_1", OwnerNodeID: "lead", SessionID: "secret-session",
		Kind: "adb", Serial: "SER1",
	})
	if _, ok, _ := rn.ClusterFSM().RemoteDevice("secret-device-key"); !ok {
		t.Fatal("claim not applied")
	}

	mux := http.NewServeMux()
	httpapi.RegisterClusterControl(mux, svc, rn, nil, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/cluster/state")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/cluster/state: status=%v err=%v", respStatus(resp), err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, leak := range []string{"remote_device", "secret-device-key", "secret-session", "projection_revision", "registration_epoch"} {
		if strings.Contains(string(body), leak) {
			t.Fatalf("GET /v1/cluster/state leaks %q: %s", leak, body)
		}
	}
	if !strings.Contains(string(body), `"lead"`) {
		t.Fatalf("GET /v1/cluster/state misses the node: %s", body)
	}
}
