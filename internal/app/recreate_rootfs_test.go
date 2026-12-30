// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ops returns what the runtime was asked to do since the last call.
func (m *mockRuntime) ops() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ops := m.opOrder
	m.opOrder = nil
	return ops
}

// Deleting a container takes its rootfs with it, so changing what is attached
// to a VM must only ever recreate.
func TestAttachDetachKeepRootfs(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	vm, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{MemoryMiB: 512, Name: "vm"})
	if err != nil {
		t.Fatal(err)
	}
	drive, err := e.svc.CreateDrive(e.loopback, domain.CreateDriveParams{Name: "d", Size: "1Mi", MountPath: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	device, err := e.svc.CreateDevice(e.loopback, domain.CreateDeviceParams{
		Name: "dev", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rw",
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"AttachDrive", func() error { return e.svc.AttachDrive(e.loopback, drive.ID, vm.ID) }},
		{"AttachDevice", func() error { return e.svc.AttachDevice(e.loopback, device.ID, vm.ID) }},
		{"DetachDevice", func() error { return e.svc.DetachDevice(e.loopback, device.ID) }},
		{"DetachDrive", func() error { return e.svc.DetachDrive(e.loopback, drive.ID) }},
	} {
		e.runtime.ops()
		if err := step.run(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got := e.runtime.ops(); !slices.Equal(got, []string{"stop", "recreate"}) {
			t.Errorf("%s: runtime ops = %v, want [stop recreate]", step.name, got)
		}
	}
}

// The clone's restored rootfs must survive adding its cloned drives.
func TestCloneSnapshotWithDrivesKeepsRestoredRootfs(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "src", "agent-a", 1<<20, 1<<20)
	e.runtime.ops()
	if _, err := e.svc.CloneSnapshot(e.agent, "src", "s", "copy"); err != nil {
		t.Fatal(err)
	}
	got := e.runtime.ops()
	if !slices.Contains(got, "recreate") || slices.Contains(got, "delete") {
		t.Errorf("runtime ops = %v, want a recreate and no delete", got)
	}
}
