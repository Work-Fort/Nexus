// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/moby/sys/mountinfo"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeNFSCmd struct {
	calls [][]string
}

func (f *fakeNFSCmd) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return nil, nil
}

func TestNFSManager_AutoRDMAThenTCPFallbackIdempotentAndUnmount(t *testing.T) {
	t.Parallel()

	spec := domain.NFSMountSpec{
		Name:       "models",
		Server:     "10.10.0.1",
		ExportPath: "/srv/models",
		MountPoint: "/mnt/nexus/models",
		ReadOnly:   true,
	}

	var activeMounts []*mountinfo.Info
	cmd := &fakeNFSCmd{}
	mgr := &NFSManager{
		Cmd:          cmd,
		MountInfoFn:  func() ([]*mountinfo.Info, error) { return activeMounts, nil },
		MkdirAllFn:   func(string, os.FileMode) error { return nil },
		RDMAHealthFn: func(context.Context) bool { return true },
	}

	// 1. Auto-selects RDMA when healthy.
	st, err := mgr.EnsureMounted(context.Background(), spec)
	if err != nil {
		t.Fatalf("EnsureMounted RDMA: %v", err)
	}
	if !st.Mounted || st.ActiveTransport != "rdma" {
		t.Fatalf("unexpected RDMA status: %+v", st)
	}
	if len(cmd.calls) != 1 || !slices.Equal(cmd.calls[0][:4], []string{"mount", "-t", "nfs4", "-o"}) || !strings.Contains(cmd.calls[0][4], "proto=rdma,port=20049") {
		t.Fatalf("unexpected mount command: %v", cmd.calls)
	}

	// 2. Idempotent skip when mountinfo reports the NFS mount is already present.
	activeMounts = []*mountinfo.Info{{
		Mountpoint: "/mnt/nexus/models",
		FSType:     "nfs4",
		Source:     "10.10.0.1:/srv/models",
		Options:    "ro",
		VFSOptions: "vers=4.2,proto=rdma,port=20049",
	}}
	st2, err := mgr.EnsureMounted(context.Background(), spec)
	if err != nil || !st2.Mounted || len(cmd.calls) != 1 {
		t.Fatalf("expected idempotent no-op when mounted; calls=%v err=%v", cmd.calls, err)
	}

	// 3. Status + Unmount on drain/undock.
	statuses, err := mgr.Status(context.Background(), []domain.NFSMountSpec{spec})
	if err != nil || len(statuses) != 1 || !statuses[0].Mounted || statuses[0].ActiveTransport != "rdma" {
		t.Fatalf("unexpected Status: %+v err=%v", statuses, err)
	}
	if err := mgr.UnmountAll(context.Background(), []domain.NFSMountSpec{spec}, true); err != nil {
		t.Fatalf("UnmountAll: %v", err)
	}
	if len(cmd.calls) != 2 || !slices.Equal(cmd.calls[1], []string{"umount", "-l", "/mnt/nexus/models"}) {
		t.Fatalf("unexpected umount command: %v", cmd.calls)
	}

	// 4. Unmounted when absent is no-op; TCP fallback when RDMA down.
	activeMounts = nil
	mgr.RDMAHealthFn = func(context.Context) bool { return false }
	stTCP, err := mgr.EnsureMounted(context.Background(), spec)
	if err != nil || stTCP.ActiveTransport != "tcp" {
		t.Fatalf("expected TCP fallback, got st=%+v err=%v", stTCP, err)
	}

	strict := spec
	strict.Transport = domain.NFSTransportRDMA
	if _, err := mgr.EnsureMounted(context.Background(), strict); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for strict RDMA down, got: %v", err)
	}

	if line := RenderNFSExportLine("/srv/models", []string{"10.10.0.0/24"}, true); !strings.Contains(line, "/srv/models 10.10.0.0/24(ro,sync,no_subtree_check,insecure)") {
		t.Fatalf("unexpected RenderNFSExportLine: %q", line)
	}
}
