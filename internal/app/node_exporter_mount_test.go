// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

const nodeExporterDest = "/usr/local/bin/node_exporter"

func newNodeExporterEnv(t *testing.T) (*app.VMService, *mockRuntime, *mockStore) {
	t.Helper()
	store, rt := newMockStore(), newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{
			DefaultImage:   "alpine:latest",
			DefaultRuntime: "io.containerd.runc.v2",
			Metrics: app.MetricsConfig{
				NodeExporterPath: "/opt/nexus/bin/node_exporter",
				ListenPort:       9100,
			},
		}),
		app.WithStorage(newMockDriveStore(), newMockStorage()),
	)
	return svc, rt, store
}

// assertNodeExporterHardened checks the node_exporter mount appears exactly
// once in mounts and is read-only, nosuid and nodev.
func assertNodeExporterHardened(t *testing.T, path string, mounts []domain.Mount) {
	t.Helper()
	var found []domain.Mount
	for _, m := range mounts {
		if m.ContainerPath == nodeExporterDest {
			found = append(found, m)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: node_exporter mounts = %+v, want exactly one", path, found)
	}
	m := found[0]
	if m.HostPath != "/opt/nexus/bin/node_exporter" {
		t.Errorf("%s: HostPath = %q", path, m.HostPath)
	}
	if !m.ReadOnly || !m.NoSuid || !m.NoDev {
		t.Errorf("%s: mount = %+v, want ReadOnly, NoSuid and NoDev", path, m)
	}
	if m.NoExec {
		t.Errorf("%s: mount = %+v, node_exporter must stay executable", path, m)
	}
}

func TestNodeExporterMountHardened_CreateVM(t *testing.T) {
	svc, rt, _ := newNodeExporterEnv(t)
	if _, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "ne-create"}); err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	assertNodeExporterHardened(t, "CreateVM", rt.lastMounts)
}

func TestNodeExporterMountHardened_StartVM(t *testing.T) {
	svc, rt, _ := newNodeExporterEnv(t)
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "ne-start"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	assertNodeExporterHardened(t, "StartVM", rt.lastStartMounts)
}

func TestNodeExporterMountHardened_UpdateImage(t *testing.T) {
	svc, rt, _ := newNodeExporterEnv(t)
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "ne-update", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	rt.mu.Lock()
	rt.lastMounts = nil
	rt.mu.Unlock()
	if _, err := svc.UpdateImage(context.Background(), vm.ID, "alpine:edge"); err != nil {
		t.Fatalf("UpdateImage: %v", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	assertNodeExporterHardened(t, "UpdateImage", rt.lastMounts)
}

func TestNodeExporterMountHardened_RecreateContainer(t *testing.T) {
	svc, rt, _ := newNodeExporterEnv(t)
	ctx := context.Background()
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "ne-recreate"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1G", MountPath: "/data"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	rt.mu.Lock()
	rt.lastMounts = nil
	before := len(rt.opOrder)
	rt.mu.Unlock()
	// Attaching a drive recreates the container.
	if err := svc.AttachDriveWithOptions(ctx, d.ID, vm.ID, app.AttachDriveOptions{}); err != nil {
		t.Fatalf("AttachDrive: %v", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	recreated := false
	for _, op := range rt.opOrder[before:] {
		recreated = recreated || op == "recreate"
	}
	if !recreated {
		t.Fatalf("ops = %v, want a recreate", rt.opOrder[before:])
	}
	assertNodeExporterHardened(t, "recreateContainer", rt.lastMounts)
}
