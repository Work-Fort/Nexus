// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

type multiAttachEnv struct {
	svc    *app.VMService
	rt     *mockRuntime
	vms    *mockStore
	drives *mockDriveStore
	drive  *domain.Drive
}

func newMultiAttachEnv(t *testing.T) multiAttachEnv {
	t.Helper()
	e := multiAttachEnv{rt: newMockRuntime(), vms: newMockStore(), drives: newMockDriveStore()}
	e.svc = app.NewVMService(e.vms, e.rt, &cni.NoopNetwork{},
		app.WithStorage(e.drives, newMockStorage()))
	d, err := e.svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "tools", Size: "1G", MountPath: "/opt/tools",
	})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	e.drive = d
	return e
}

func (e multiAttachEnv) vm(t *testing.T, name string) *domain.VM {
	t.Helper()
	vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: name, Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM %s: %v", name, err)
	}
	return vm
}

func (e multiAttachEnv) attach(t *testing.T, vm *domain.VM, readOnly bool) {
	t.Helper()
	if err := e.svc.AttachDriveWithOptions(context.Background(), e.drive.ID, vm.ID,
		app.AttachDriveOptions{ReadOnly: readOnly}); err != nil {
		t.Fatalf("attach %s (ro=%v): %v", vm.Name, readOnly, err)
	}
}

func (e multiAttachEnv) attachments(t *testing.T) map[string]bool {
	t.Helper()
	d, err := e.drives.GetDrive(context.Background(), e.drive.ID)
	if err != nil {
		t.Fatalf("GetDrive: %v", err)
	}
	out := map[string]bool{}
	for _, a := range d.Attachments {
		out[a.VMID] = a.ReadOnly
	}
	return out
}

func (e multiAttachEnv) setState(vm *domain.VM, state domain.VMState) {
	e.vms.mu.Lock()
	e.vms.vms[vm.ID].State = state
	e.vms.mu.Unlock()
}

func (e multiAttachEnv) mountReadOnly(t *testing.T) bool {
	t.Helper()
	e.rt.mu.Lock()
	defer e.rt.mu.Unlock()
	for _, m := range e.rt.lastMounts {
		if m.ContainerPath == "/opt/tools" {
			return m.ReadOnly
		}
	}
	t.Fatalf("drive mount missing from %+v", e.rt.lastMounts)
	return false
}

func TestDriveMultiAttach_ManyReadersOneWriter(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	r1, r2, w, w2 := e.vm(t, "r1"), e.vm(t, "r2"), e.vm(t, "w"), e.vm(t, "w2")

	e.attach(t, r1, true)
	if !e.mountReadOnly(t) {
		t.Fatal("r1 mount is writable")
	}
	// Other attached VMs may be running while another VM attaches.
	e.setState(r1, domain.VMStateRunning)
	e.attach(t, r2, true)
	e.attach(t, w, false)
	if e.mountReadOnly(t) {
		t.Fatal("writer mount is read-only")
	}
	want := map[string]bool{r1.ID: true, r2.ID: true, w.ID: false}
	if got := e.attachments(t); len(got) != 3 || got[r1.ID] != true || got[r2.ID] != true || got[w.ID] != false {
		t.Fatalf("attachments = %v, want %v", got, want)
	}

	// A second writer is refused.
	err := e.svc.AttachDriveWithOptions(ctx, e.drive.ID, w2.ID, app.AttachDriveOptions{})
	if !errors.Is(err, domain.ErrDriveAttached) {
		t.Fatalf("second writer err = %v, want ErrDriveAttached", err)
	}
	// The same VM twice is a validation error, whatever the mode.
	for _, ro := range []bool{true, false} {
		err = e.svc.AttachDriveWithOptions(ctx, e.drive.ID, r2.ID, app.AttachDriveOptions{ReadOnly: ro})
		if !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("same VM twice (ro=%v) err = %v, want ErrValidation", ro, err)
		}
	}
	// More readers are still fine.
	e.attach(t, w2, true)
	if got := e.attachments(t); len(got) != 4 {
		t.Fatalf("attachments = %v, want 4", got)
	}

	// Each VM's container gets its own mode.
	for _, tc := range []struct {
		vm *domain.VM
		ro bool
	}{{r2, true}, {w, false}} {
		if _, err := e.svc.UpdateImage(ctx, tc.vm.ID, "alpine:edge"); err != nil {
			t.Fatalf("UpdateImage %s: %v", tc.vm.Name, err)
		}
		if got := e.mountReadOnly(t); got != tc.ro {
			t.Fatalf("%s mount read-only = %v, want %v", tc.vm.Name, got, tc.ro)
		}
	}
}

func TestDriveMultiAttach_WriterAloneIsTodaysBehaviour(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	a, b := e.vm(t, "a"), e.vm(t, "b")
	e.attach(t, a, false)
	if err := e.svc.AttachDrive(ctx, e.drive.ID, b.ID); !errors.Is(err, domain.ErrDriveAttached) {
		t.Fatalf("err = %v, want ErrDriveAttached", err)
	}
	if err := e.svc.DetachDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DetachDrive with one attachment: %v", err)
	}
	if got := e.attachments(t); len(got) != 0 {
		t.Fatalf("attachments = %v, want none", got)
	}
	if err := e.svc.DetachDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DetachDrive when detached: %v", err)
	}
}

func TestDriveMultiAttach_DetachByVM(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	r1, r2, w := e.vm(t, "r1"), e.vm(t, "r2"), e.vm(t, "w")
	e.attach(t, r1, true)
	e.attach(t, r2, true)
	e.attach(t, w, false)

	if err := e.svc.DetachDrive(ctx, e.drive.ID); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("detach without VM err = %v, want ErrValidation", err)
	}
	// The VM being detached must be stopped; others may run.
	e.setState(r1, domain.VMStateRunning)
	if err := e.svc.DetachDriveFromVM(ctx, e.drive.ID, r1.Name); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("detach running VM err = %v, want ErrInvalidState", err)
	}
	if err := e.svc.DetachDriveFromVM(ctx, e.drive.ID, w.Name); err != nil {
		t.Fatalf("detach writer: %v", err)
	}
	if got := e.attachments(t); len(got) != 2 || !got[r1.ID] || !got[r2.ID] {
		t.Fatalf("attachments = %v, want r1 and r2 read-only", got)
	}
	// Not attached to this VM: a no-op.
	if err := e.svc.DetachDriveFromVM(ctx, e.drive.ID, w.ID); err != nil {
		t.Fatalf("detach unattached VM: %v", err)
	}
	// With the writer gone, a new writer may attach.
	e.attach(t, w, false)
}

func TestDriveMultiAttach_DeleteRefusedWhileAnyAttachment(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	r1, r2 := e.vm(t, "r1"), e.vm(t, "r2")
	e.attach(t, r1, true)
	e.attach(t, r2, true)
	for _, vm := range []*domain.VM{r1, r2} {
		if err := e.svc.DeleteDrive(ctx, e.drive.ID); !errors.Is(err, domain.ErrDriveAttached) {
			t.Fatalf("delete err = %v, want ErrDriveAttached", err)
		}
		if err := e.svc.DetachDriveFromVM(ctx, e.drive.ID, vm.ID); err != nil {
			t.Fatalf("detach %s: %v", vm.Name, err)
		}
	}
	if err := e.svc.DeleteDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("delete detached drive: %v", err)
	}
}

func TestDriveMultiAttach_DeleteVMKeepsOtherAttachments(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	r1, r2, w := e.vm(t, "r1"), e.vm(t, "r2"), e.vm(t, "w")
	e.attach(t, r1, true)
	e.attach(t, r2, true)
	e.attach(t, w, false)
	for _, vm := range []*domain.VM{r1, w} {
		if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
			t.Fatalf("DeleteVM %s: %v", vm.Name, err)
		}
	}
	if got := e.attachments(t); len(got) != 1 || !got[r2.ID] {
		t.Fatalf("attachments = %v, want only r2 read-only", got)
	}
}

func TestDriveMultiAttach_ExportImportKeepsEachVMsMode(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	r, w := e.vm(t, "reader"), e.vm(t, "writer")
	e.attach(t, r, true)
	e.attach(t, w, false)

	var archive bytes.Buffer
	if err := e.svc.ExportVM(ctx, r.ID, false, &archive); err != nil {
		t.Fatalf("ExportVM: %v", err)
	}
	// Free the names the import needs.
	for _, vm := range []*domain.VM{r, w} {
		if err := e.svc.DetachDriveFromVM(ctx, e.drive.ID, vm.ID); err != nil {
			t.Fatalf("detach %s: %v", vm.Name, err)
		}
	}
	if err := e.svc.DeleteVM(ctx, r.ID); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}
	if err := e.svc.DeleteDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DeleteDrive: %v", err)
	}

	result, err := e.svc.ImportVM(ctx, &archive, false)
	if err != nil {
		t.Fatalf("ImportVM: %v", err)
	}
	drives, err := e.drives.GetDrivesByVM(ctx, result.VM.ID)
	if err != nil || len(drives) != 1 || len(drives[0].Attachments) != 1 || !drives[0].ReadOnlyFor(result.VM.ID) {
		t.Fatalf("imported drives = (%+v, %v), want one read-only attachment", drives, err)
	}
}

func TestDriveMultiAttach_Clone(t *testing.T) {
	tests := []struct {
		name      string
		writer    domain.VMState // "" for no writer
		allowLive bool
		wantErr   error
	}{
		{name: "running readers only"},
		{name: "running readers and stopped writer", writer: domain.VMStateStopped},
		{name: "running readers and running writer", writer: domain.VMStateRunning, wantErr: domain.ErrInvalidState},
		{name: "running writer with allow_live", writer: domain.VMStateRunning, allowLive: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			svc, _, store, cleanup := newCloneTestSvc(t)
			defer cleanup()
			src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "10Mi", MountPath: "/src"})
			if err != nil {
				t.Fatalf("CreateDrive: %v", err)
			}
			seed := func(id string, state domain.VMState, readOnly bool) {
				t.Helper()
				vm := &domain.VM{
					ID: id, Name: id, State: state,
					RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
				}
				if err := store.Create(ctx, vm); err != nil {
					t.Fatalf("seed VM: %v", err)
				}
				if err := store.AttachDrive(ctx, src.ID, id, readOnly); err != nil {
					t.Fatalf("AttachDrive: %v", err)
				}
			}
			seed("reader1", domain.VMStateRunning, true)
			seed("reader2", domain.VMStateRunning, true)
			if tt.writer != "" {
				seed("writer", tt.writer, false)
			}
			_, err = svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "src", Name: "copy", AllowLive: tt.allowLive})
			if tt.wantErr == nil && err != nil {
				t.Fatalf("CloneDrive: %v", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
