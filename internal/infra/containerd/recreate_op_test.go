// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/containerd/typeurl/v2"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func (e recreateEnv) spec(t *testing.T) *specs.Spec {
	t.Helper()
	v, err := typeurl.UnmarshalAny(e.containers.record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return v.(*specs.Spec)
}

func (e recreateEnv) recreate(opts ...domain.CreateOpt) error {
	return e.runtime.Recreate(context.Background(), "vm1", "img", "", opts...)
}

func TestRecreateKeepsSnapshotAndRebuildsSpec(t *testing.T) {
	e := newRecreateEnv(t)
	e.containers.record.Labels = map[string]string{"other": "kept"}
	mounts := []domain.Mount{{HostPath: "/host/data", ContainerPath: "/data", ReadOnly: true}}
	if err := e.recreate(domain.WithMounts(mounts), domain.WithStopSignal(12)); err != nil {
		t.Fatalf("Recreate: %v", err)
	}
	rec := e.containers.record
	if rec.SnapshotKey != "custom-key" || len(e.snapshots.prepared) != 0 {
		t.Errorf("snapshot key = %q, prepared %v; want the existing snapshot", rec.SnapshotKey, e.snapshots.prepared)
	}
	if len(e.snapshots.removed) != 0 {
		t.Errorf("removed snapshots %v", e.snapshots.removed)
	}
	if !slices.Equal(e.leases.resources, []string{"custom-key"}) || !e.leases.deleted {
		t.Errorf("leased %v, released %v; want custom-key leased then released", e.leases.resources, e.leases.deleted)
	}
	if rec.Labels["other"] != "kept" || rec.Labels[labelStopSignal] != strconv.Itoa(12) {
		t.Errorf("labels = %v", rec.Labels)
	}
	hasData := func() bool {
		return slices.ContainsFunc(e.spec(t).Mounts, func(m specs.Mount) bool { return m.Destination == "/data" })
	}
	if !hasData() {
		t.Error("new mount missing from the spec")
	}
	if got := e.env(t); slices.Contains(got, "STALE=1") {
		t.Errorf("env = %v, want a freshly built spec", got)
	}

	// Detaching: what is no longer asked for is gone.
	if err := e.recreate(); err != nil {
		t.Fatalf("second Recreate: %v", err)
	}
	if hasData() {
		t.Error("removed mount still in the spec")
	}
	if _, ok := e.containers.record.Labels[labelStopSignal]; ok {
		t.Error("stale stop signal label kept")
	}
}

func TestRecreateMissingContainerUsesSurvivingSnapshot(t *testing.T) {
	e := newRecreateEnv(t)
	e.containers.record = nil
	if err := e.recreate(); err != nil {
		t.Fatalf("Recreate: %v", err)
	}
	if got := e.containers.record.SnapshotKey; got != "vm1-snap" || len(e.snapshots.prepared) != 0 {
		t.Errorf("snapshot key = %q, prepared %v", got, e.snapshots.prepared)
	}
}

func TestRecreateMissingSnapshotStartsFromImage(t *testing.T) {
	e := newRecreateEnv(t)
	e.snapshots.missing = map[string]bool{"custom-key": true}
	if err := e.recreate(); err != nil {
		t.Fatalf("Recreate: %v", err)
	}
	if !slices.Contains(e.snapshots.prepared, "custom-key") || e.containers.record.SnapshotKey != "custom-key" {
		t.Errorf("prepared %v, key %q; want a new custom-key", e.snapshots.prepared, e.containers.record.SnapshotKey)
	}
}

func TestRecreateFailsBeforeDelete(t *testing.T) {
	tests := map[string]func(recreateEnv) error{
		"image config": func(e recreateEnv) error {
			delete(e.content.blobs, e.config.Digest)
			return e.recreate()
		},
		"missing device": func(e recreateEnv) error {
			return e.recreate(domain.WithDevices([]domain.DeviceInfo{{HostPath: "/dev/nexus-none", ContainerPath: "/dev/x"}}))
		},
		"root quota": func(e recreateEnv) error { // no quota helper
			return e.recreate(domain.WithRootSize(1 << 20))
		},
		"kata with CDI": func(e recreateEnv) error {
			return e.runtime.Recreate(context.Background(), "vm1", "img", "io.containerd.kata.v2",
				domain.WithDevices([]domain.DeviceInfo{{HostPath: "vendor.example/gpu=0"}}))
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			e := newRecreateEnv(t)
			if err := run(e); err == nil {
				t.Fatal("Recreate succeeded, want an error")
			}
			if e.containers.deleted {
				t.Error("container deleted before the failure")
			}
		})
	}
}

func TestRecreateCreateFailureKeepsLease(t *testing.T) {
	e := newRecreateEnv(t)
	e.containers.createErr = errors.New("boom")
	if err := e.recreate(); err == nil {
		t.Fatal("Recreate succeeded, want the create error")
	}
	if e.leases.deleted {
		t.Error("lease deleted, leaving the snapshot unprotected")
	}
}

// With no snapshot left the quota can only be set after the create. If that
// fails, even because the caller gave up, no unlimited container may remain.
func TestRecreateQuotaFailureAfterCreateRollsBack(t *testing.T) {
	e := newRecreateEnv(t)
	e.snapshots.missing = map[string]bool{"custom-key": true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.containers.onDelete = cancel

	// There is no quota helper, so setting the quota fails.
	if err := e.runtime.Recreate(ctx, "vm1", "img", "", domain.WithRootSize(1<<20)); err == nil {
		t.Fatal("Recreate succeeded, want the quota error")
	}
	if e.containers.record != nil {
		t.Error("container left without its root quota")
	}
}
