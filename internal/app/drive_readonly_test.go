// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

func TestAttachDriveReadOnly_MountLifecycle(t *testing.T) {
	ctx := context.Background()
	driveStore := newMockDriveStore()
	rt := newMockRuntime()
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{},
		app.WithStorage(driveStore, newMockStorage()))

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "ro-vm", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "secrets", Size: "1G", MountPath: "/run/secrets"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}

	assertMountRO := func(step string) {
		t.Helper()
		rt.mu.Lock()
		defer rt.mu.Unlock()
		for _, m := range rt.lastMounts {
			if m.ContainerPath == "/run/secrets" {
				if !m.ReadOnly {
					t.Fatalf("%s: mount is writable, want read-only", step)
				}
				return
			}
		}
		t.Fatalf("%s: drive mount missing from %+v", step, rt.lastMounts)
	}
	assertDrive := func(step, vmID string, readOnly bool) {
		t.Helper()
		got, err := driveStore.GetDrive(ctx, d.ID)
		if err != nil {
			t.Fatalf("%s: GetDrive: %v", step, err)
		}
		if got.PrimaryVMID() != vmID || got.ReadOnlyFor(vmID) != readOnly || len(got.Attachments) > 1 {
			t.Fatalf("%s: drive attachments = %+v, want (vm %q, ro %v)",
				step, got.Attachments, vmID, readOnly)
		}
	}

	if err := svc.AttachDriveWithOptions(ctx, d.ID, vm.ID, app.AttachDriveOptions{ReadOnly: true}); err != nil {
		t.Fatalf("attach: %v", err)
	}
	assertMountRO("attach")
	assertDrive("attach", vm.ID, true)

	if _, err := svc.UpdateImage(ctx, vm.ID, "alpine:edge"); err != nil {
		t.Fatalf("UpdateImage: %v", err)
	}
	assertMountRO("update image")

	rt.mu.Lock()
	rt.createErr = errors.New("boom create")
	rt.mu.Unlock()
	if err := svc.DetachDrive(ctx, d.ID); err == nil {
		t.Fatal("DetachDrive succeeded, want recreate error")
	}
	assertDrive("detach rollback", vm.ID, true)

	rt.mu.Lock()
	rt.createErr = nil
	rt.mu.Unlock()
	if err := svc.DetachDrive(ctx, d.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	assertDrive("detach", "", false)
}

func TestCloneDrive_AttachedSource(t *testing.T) {
	tests := []struct {
		name      string
		state     domain.VMState
		readOnly  bool
		allowLive bool
		wantErr   error
	}{
		{name: "read-only on running VM", state: domain.VMStateRunning, readOnly: true},
		{name: "read-write on stopped VM", state: domain.VMStateStopped},
		{name: "read-write on running VM", state: domain.VMStateRunning, wantErr: domain.ErrInvalidState},
		{name: "read-write on running VM with allow_live", state: domain.VMStateRunning, allowLive: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			svc, fs, store, cleanup := newCloneTestSvc(t)
			defer cleanup()

			src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "10Mi", MountPath: "/src"})
			if err != nil {
				t.Fatalf("CreateDrive: %v", err)
			}
			vm := &domain.VM{
				ID:              "vmfakeid000x",
				Name:            "holder",
				State:           tt.state,
				RestartPolicy:   domain.RestartPolicyNone,
				RestartStrategy: domain.RestartStrategyBackoff,
				CreatedAt:       time.Now().UTC(),
			}
			if err := store.Create(ctx, vm); err != nil {
				t.Fatalf("seed VM: %v", err)
			}
			if err := store.AttachDrive(ctx, src.ID, vm.ID, tt.readOnly); err != nil {
				t.Fatalf("AttachDrive: %v", err)
			}

			clone, err := svc.CloneDrive(ctx, app.CloneDriveParams{
				SourceVolumeRef: "src", Name: "copy", AllowLive: tt.allowLive,
			})
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if fs.volumes["copy"] {
					t.Fatal("rejected clone created a volume")
				}
				return
			}
			if err != nil {
				t.Fatalf("CloneDrive: %v", err)
			}
			got, err := store.GetDrive(ctx, clone.ID)
			if err != nil {
				t.Fatalf("GetDrive: %v", err)
			}
			if got.Attached() {
				t.Fatalf("clone attachments = %+v, want detached", got.Attachments)
			}
		})
	}
}

func TestExportImport_PreservesReadOnlyDrive(t *testing.T) {
	ctx := context.Background()
	driveStore := newMockDriveStore()
	rt := newMockRuntime()
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{},
		app.WithStorage(driveStore, newMockStorage()))

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "ro-export", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "seed", Size: "1G", MountPath: "/seed"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	if err := svc.AttachDriveWithOptions(ctx, d.ID, vm.ID, app.AttachDriveOptions{ReadOnly: true}); err != nil {
		t.Fatalf("attach: %v", err)
	}
	var archive bytes.Buffer
	if err := svc.ExportVM(ctx, vm.ID, false, &archive); err != nil {
		t.Fatalf("ExportVM: %v", err)
	}
	if err := svc.DetachDrive(ctx, d.ID); err != nil {
		t.Fatalf("detach: %v", err)
	}
	if err := svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}
	if err := svc.DeleteDrive(ctx, d.ID); err != nil {
		t.Fatalf("DeleteDrive: %v", err)
	}

	result, err := svc.ImportVM(ctx, &archive, false)
	if err != nil {
		t.Fatalf("ImportVM: %v", err)
	}
	drives, err := driveStore.GetDrivesByVM(ctx, result.VM.ID)
	if err != nil || len(drives) != 1 || !drives[0].ReadOnlyFor(result.VM.ID) {
		t.Fatalf("imported drives = (%+v, %v), want one read-only drive", drives, err)
	}
	if len(rt.lastMounts) != 1 || !rt.lastMounts[0].ReadOnly {
		t.Fatalf("imported mounts = %+v, want one read-only mount", rt.lastMounts)
	}
}
