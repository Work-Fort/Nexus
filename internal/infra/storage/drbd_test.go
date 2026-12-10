// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeDRBDCmd struct {
	calls [][]string
	out   map[string]string
	err   error
}

func (f *fakeDRBDCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.err != nil {
		return []byte("command failed"), f.err
	}
	key := name + " " + strings.Join(args, " ")
	if v, ok := f.out[key]; ok {
		return []byte(v), nil
	}
	return nil, nil
}

func TestDRBDBackendLifecycle(t *testing.T) {
	dir := t.TempDir()
	cmd := &fakeDRBDCmd{
		out: map[string]string{
			"drbdadm status pgdata": `pgdata role:Primary
  disk:UpToDate
  node-b connection:Connected role:Secondary
    peer-disk:UpToDate
`,
		},
	}
	be := &DRBDBackend{ConfigDir: dir, Cmd: cmd}

	res := domain.SyncBlockResource{
		Name:        "pgdata",
		Protocol:    "C",
		PrimaryNode: "node-a",
		AutoPromote: true,
		Nodes: []domain.SyncBlockNode{
			{Name: "node-b", Address: "10.88.0.2", Device: "/dev/drbd0", Disk: "/dev/nvme0n1p3"},
			{Name: "node-a", Address: "10.88.0.1", Port: 7790, Device: "/dev/drbd0", Disk: "/dev/nvme0n1p3"},
		},
	}

	if err := be.EnsureResource(context.Background(), res); err != nil {
		t.Fatalf("EnsureResource: %v", err)
	}
	rawCfg, err := os.ReadFile(filepath.Join(dir, "pgdata.res"))
	if err != nil {
		t.Fatalf("read written res config: %v", err)
	}
	cfg := string(rawCfg)
	if !strings.Contains(cfg, "protocol C;") || !strings.Contains(cfg, "address 10.88.0.1:7790;") || !strings.Contains(cfg, "hosts node-a node-b;") {
		t.Fatalf("unexpected rendered config:\n%s", cfg)
	}

	if err := be.PromotePrimary(context.Background(), "pgdata"); err != nil {
		t.Fatalf("PromotePrimary: %v", err)
	}
	st, err := be.Status(context.Background(), "pgdata")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Role != "Primary" || st.DiskState != "UpToDate" || !st.InSync || st.PeerStates["node-b"] != "Connected/UpToDate" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if err := be.DemoteSecondary(context.Background(), "pgdata"); err != nil {
		t.Fatalf("DemoteSecondary: %v", err)
	}
	if err := be.Disconnect(context.Background(), "pgdata"); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if len(cmd.calls) != 5 {
		t.Fatalf("expected 5 drbdadm invocations, got %v", cmd.calls)
	}

	// Ephemeral member must be rejected without touching filesystem or invoking drbdadm.
	res.Nodes[1].Ephemeral = true
	if err := be.EnsureResource(context.Background(), res); err == nil {
		t.Fatal("expected EnsureResource to reject ephemeral node")
	}
	if len(cmd.calls) != 5 {
		t.Fatalf("drbdadm must not run when validation rejects ephemeral node")
	}
}
