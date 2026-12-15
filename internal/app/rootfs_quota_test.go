// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// rootQuotaEnv holds a stopped VM "src" with a 1 MiB rootfs limit.
func rootQuotaEnv(t *testing.T) quotaEnv {
	t.Helper()
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "src", "agent-a", 1<<20, 1<<20)
	return e
}

const rootQuotaCall = "vm-src-snap=1048576"

// Snapshotting and restoring replace the writable layer, and with it the quota.
func TestSnapshotOperationsReapplyRootQuota(t *testing.T) {
	ops := map[string]struct {
		hook func(*mockRuntime, func())
		run  func(quotaEnv, context.Context) error
	}{
		"create": {
			func(m *mockRuntime, f func()) { m.onSnapshotRootfs = f },
			func(e quotaEnv, ctx context.Context) error {
				_, err := e.svc.CreateSnapshot(ctx, "src", "new")
				return err
			},
		},
		"restore": {
			func(m *mockRuntime, f func()) { m.onRestoreRootfs = f },
			func(e quotaEnv, ctx context.Context) error { return e.svc.RestoreSnapshot(ctx, "src", "s") },
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			e := rootQuotaEnv(t)
			// The caller gives up as soon as the layer is replaced.
			ctx, cancel := context.WithCancel(e.agent)
			defer cancel()
			op.hook(e.runtime, cancel)
			// Later steps may fail on the dead context; the quota must not.
			_ = op.run(e, ctx)
			if !slices.Equal(e.runtime.quotaCalls, []string{rootQuotaCall}) {
				t.Errorf("quota calls = %v", e.runtime.quotaCalls)
			}
		})

		t.Run(name+" quota failure", func(t *testing.T) {
			e := rootQuotaEnv(t)
			e.runtime.quotaErr = errQuota
			if err := op.run(e, e.agent); !errors.Is(err, errQuota) {
				t.Fatalf("err = %v, want the quota error", err)
			}
		})
	}
}

// The committed rootfs can't be withdrawn, so the snapshot is still recorded.
func TestCreateSnapshotQuotaFailureKeepsSnapshot(t *testing.T) {
	e := rootQuotaEnv(t)
	e.runtime.quotaErr = errQuota
	if _, err := e.svc.CreateSnapshot(e.agent, "src", "new"); !errors.Is(err, errQuota) {
		t.Fatalf("err = %v, want the quota error", err)
	}
	snaps, err := e.svc.ListSnapshots(e.agent, "src")
	if err != nil || len(snaps) != 2 {
		t.Fatalf("snapshots = %d, %v; want the seeded one and the new one", len(snaps), err)
	}
}

func TestStartPassesRootSize(t *testing.T) {
	e := rootQuotaEnv(t)
	if err := e.svc.StartVM(e.loopback, "src"); err != nil {
		t.Fatal(err)
	}
	if e.runtime.lastStartRootSize != 1<<20 {
		t.Errorf("root size = %d, want %d", e.runtime.lastStartRootSize, 1<<20)
	}
}

func TestCloneSnapshotRollsBackAfterCallerGivesUp(t *testing.T) {
	e := rootQuotaEnv(t)
	ctx, cancel := context.WithCancel(e.agent)
	defer cancel()
	e.runtime.onRestoreRootfs = cancel
	e.runtime.ops()
	if _, err := e.svc.CloneSnapshot(ctx, "src", "s", "copy"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
	if got := e.runtime.ops(); !slices.Contains(got, "delete") || len(e.runtime.containers) != 0 {
		t.Errorf("runtime ops = %v, containers = %v; want the clone deleted", got, e.runtime.containers)
	}
	vms, err := e.store.List(context.Background(), domain.VMFilter{})
	if err != nil || len(vms) != 1 {
		t.Errorf("vms = %d, %v; want only the source", len(vms), err)
	}
}

func TestCloneSnapshotRefusedBeforeAnythingIsCreated(t *testing.T) {
	e := rootQuotaEnv(t)
	e.runtime.checkCloneErr = domain.ErrValidation
	e.runtime.ops()
	containers := len(e.runtime.containers)
	if _, err := e.svc.CloneSnapshot(e.agent, "src", "s", "copy"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want ErrValidation", err)
	}
	if got := e.runtime.ops(); len(got) != 0 || len(e.runtime.containers) != containers {
		t.Errorf("runtime ops = %v, containers = %v; want nothing touched", got, e.runtime.containers)
	}
}
