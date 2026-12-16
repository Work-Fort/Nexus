// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/errdefs"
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

// CheckCreate finds what Create would fail on, and touches no container.
func TestCheckCreateChangesNothing(t *testing.T) {
	missing := domain.WithDevices([]domain.DeviceInfo{{HostPath: "/dev/nexus-none", ContainerPath: "/dev/x"}})
	for _, tc := range []struct {
		name    string
		prepare func(*recreateEnv)
		runtime string
		opts    []domain.CreateOpt
		wantErr bool
	}{
		{name: "usable image"},
		{name: "image config", prepare: func(e *recreateEnv) { delete(e.content.blobs, e.config.Digest) }, wantErr: true},
		{name: "missing device", opts: []domain.CreateOpt{missing}, wantErr: true},
		{name: "root size on overlayfs", prepare: func(e *recreateEnv) { e.runtime.snapshotter = "overlayfs" },
			opts: []domain.CreateOpt{domain.WithRootSize(1 << 20)}, wantErr: true},
		{name: "kata with CDI", runtime: "io.containerd.kata.v2",
			opts: []domain.CreateOpt{domain.WithDevices([]domain.DeviceInfo{{HostPath: "vendor.example/gpu=0"}})}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRecreateEnv(t)
			if tc.prepare != nil {
				tc.prepare(&e)
			}
			err := e.runtime.CheckCreate(context.Background(), "vm1", "img", tc.runtime, tc.opts...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error: %v", err, tc.wantErr)
			}
			if e.containers.deleted || e.containers.createCtx != nil || slices.Contains(e.snapshots.prepared, "vm1-snap") || len(e.snapshots.removed) != 0 {
				t.Errorf("deleted %v, created %v, prepared %v, removed %v; want no change", e.containers.deleted,
					e.containers.createCtx != nil, e.snapshots.prepared, e.snapshots.removed)
			}
		})
	}
}

// A snapshot left by a failed Create would become the rootfs of the next
// container with that ID, whatever its image. One that may belong to an
// existing container stays.
func TestCreateFailureRemovesItsSnapshot(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want []string
	}{
		{errors.New("boom"), []string{"vm1-snap"}},
		{errdefs.ErrAlreadyExists, nil},
	} {
		e := newRecreateEnv(t)
		e.containers.record, e.containers.createErr = nil, tc.err
		if err := e.runtime.Create(context.Background(), "vm1", "img", ""); !errors.Is(err, tc.err) {
			t.Fatalf("err = %v, want %v", err, tc.err)
		}
		if !slices.Equal(e.snapshots.removed, tc.want) {
			t.Errorf("%v: removed %v, want %v", tc.err, e.snapshots.removed, tc.want)
		}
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

// fakeQuotaHelper stands in for nexus-quota with a shell script.
func fakeQuotaHelper(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nexus-quota")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// With no snapshot left, the rootfs is rebuilt from the image and limited
// afterwards. If that fails, even because the caller gave up, the unlimited
// snapshot must go, and the container stay so a later attempt can rebuild it.
func TestFreshSnapshotQuota(t *testing.T) {
	paths := map[string]func(context.Context, *Runtime) error{
		"recreate": func(ctx context.Context, r *Runtime) error {
			return r.Recreate(ctx, "vm1", "img", "", domain.WithRootSize(1<<20))
		},
		"start": func(ctx context.Context, r *Runtime) error {
			return r.Start(ctx, "vm1", domain.WithRootSize(1<<20))
		},
	}
	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			e := newRecreateEnv(t)
			e.snapshots.missing = map[string]bool{"custom-key": true}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e.containers.onDelete = cancel

			// There is no quota helper, so setting the quota fails.
			if err := run(ctx, e.runtime); err == nil {
				t.Fatal("succeeded, want the quota error")
			}
			if !slices.Equal(e.snapshots.removed, []string{"custom-key"}) {
				t.Errorf("removed %v, want the unlimited snapshot", e.snapshots.removed)
			}
			if e.containers.record == nil || e.tasks.created {
				t.Errorf("container kept = %v, task created = %v", e.containers.record != nil, e.tasks.created)
			}
		})

		t.Run(name+" with a quota helper", func(t *testing.T) {
			e := newRecreateEnv(t)
			e.snapshots.missing = map[string]bool{"custom-key": true}
			e.snapshots.mounts = []mount.Mount{{Type: "bind", Source: "/subvol"}}
			args := filepath.Join(t.TempDir(), "args")
			e.runtime.quotaHelper = fakeQuotaHelper(t, `echo "$@" >> `+args)

			if err := run(context.Background(), e.runtime); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(args)
			if err != nil || string(got) != "set-limit /subvol 1048576\n" {
				t.Errorf("helper args = %q, %v", got, err)
			}
			if len(e.snapshots.removed) != 0 {
				t.Errorf("removed %v", e.snapshots.removed)
			}
		})
	}
}

func TestStartLimitsSurvivingSnapshot(t *testing.T) {
	e := newRecreateEnv(t)
	e.snapshots.mounts = []mount.Mount{{Type: "bind", Source: "/subvol"}}
	args := filepath.Join(t.TempDir(), "args")
	e.runtime.quotaHelper = fakeQuotaHelper(t, `echo "$@" >> `+args)

	if err := e.runtime.Start(context.Background(), "vm1", domain.WithRootSize(1<<20)); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, err := os.ReadFile(args)
	if err != nil || string(got) != "set-limit /subvol 1048576\n" {
		t.Errorf("helper args = %q, %v", got, err)
	}
	if !e.tasks.created {
		t.Error("no task created")
	}
}

func TestStartQuotaFailureKeepsContainer(t *testing.T) {
	e := newRecreateEnv(t)
	e.snapshots.mounts = []mount.Mount{{Type: "bind", Source: "/subvol"}}
	e.runtime.quotaHelper = fakeQuotaHelper(t, "exit 1")

	if err := e.runtime.Start(context.Background(), "vm1", domain.WithRootSize(1<<20)); err == nil {
		t.Fatal("Start succeeded, want the quota error")
	}
	if e.containers.deleted || e.tasks.created || len(e.snapshots.removed) != 0 {
		t.Errorf("container deleted = %v, task created = %v, removed %v",
			e.containers.deleted, e.tasks.created, e.snapshots.removed)
	}
}

// Changed limits reach a container that is started again, and its rootfs stays.
func TestStartReplacesLimits(t *testing.T) {
	e := newRecreateEnv(t)
	start := func(opts ...domain.CreateOpt) *specs.LinuxResources {
		t.Helper()
		if err := e.runtime.Start(context.Background(), "vm1", opts...); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if rec := e.containers.record; rec.SnapshotKey != "custom-key" || len(e.snapshots.prepared)+len(e.snapshots.removed) != 0 {
			t.Fatalf("snapshot key = %q, prepared %v, removed %v; want the existing snapshot", rec.SnapshotKey, e.snapshots.prepared, e.snapshots.removed)
		}
		return e.spec(t).Linux.Resources
	}
	check := func(step string, res *specs.LinuxResources) {
		t.Helper()
		if res.CPU == nil || *res.CPU.Quota != 400000 || *res.CPU.Period != 100000 ||
			res.Memory == nil || *res.Memory.Limit != 8<<30 || *res.Memory.Swap != 8<<30 {
			t.Errorf("%s: cpu %+v, memory %+v; want 4 cores and 8 GiB", step, res.CPU, res.Memory)
		}
	}
	limits := func(cores, memGiB int64) []domain.CreateOpt {
		return []domain.CreateOpt{domain.WithReplaceLimits(), domain.WithCPULimit(cores*100000, 100000, 0), domain.WithMemoryLimit(memGiB << 30)}
	}
	start(limits(1, 1)...)
	check("raised", start(limits(4, 8)...))
	check("not given", start())
	if res := start(limits(0, 0)...); res.CPU != nil || res.Memory != nil {
		t.Errorf("removed: cpu %+v, memory %+v; want none", res.CPU, res.Memory)
	}
}
