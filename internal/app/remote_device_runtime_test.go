// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

const fakeRemoteDeviceDir = "/var/lib/fake/remote-devices/run"

type remoteDevicePrepareCall struct {
	vmID, instanceID string
}

type fakeRemoteDeviceRuntime struct {
	mu         sync.Mutex
	prepareErr error
	prepares   []remoteDevicePrepareCall
	removes    []string
}

func (f *fakeRemoteDeviceRuntime) Prepare(vmID, instanceID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prepares = append(f.prepares, remoteDevicePrepareCall{vmID, instanceID})
	if f.prepareErr != nil {
		return "", f.prepareErr
	}
	return fakeRemoteDeviceDir, nil
}

func (f *fakeRemoteDeviceRuntime) Resume(string, string) error { return nil }

func (f *fakeRemoteDeviceRuntime) Remove(vmID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removes = append(f.removes, vmID)
}

func (f *fakeRemoteDeviceRuntime) prepareCalls() []remoteDevicePrepareCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.prepares)
}

func (f *fakeRemoteDeviceRuntime) removeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.removes)
}

// startVMWithRemoteDeviceRuntime creates and starts a VM on a service that
// uses f.
func startVMWithRemoteDeviceRuntime(t *testing.T, f *fakeRemoteDeviceRuntime) (*app.VMService, *mockStore, *mockRuntime, *domain.VM) {
	t.Helper()
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithRemoteDeviceEndpoints(f))

	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "remote-dev", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("start: %v", err)
	}
	return svc, store, rt, vm
}

// remoteDeviceStartConfig returns the mounts and removed mounts of the last
// runtime Start, as mockRuntime applied its opts to a domain.CreateConfig.
func remoteDeviceStartConfig(rt *mockRuntime) (mounts []domain.Mount, removed []string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, m := range rt.lastStartMounts {
		if m.ContainerPath == domain.RemoteDeviceRuntimeDir {
			mounts = append(mounts, m)
		}
	}
	return mounts, slices.Clone(rt.lastStartRemoved)
}

func TestStartVMRemoteDeviceRuntimeMount(t *testing.T) {
	f := &fakeRemoteDeviceRuntime{}
	_, store, rt, vm := startVMWithRemoteDeviceRuntime(t, f)

	stored, err := store.Get(context.Background(), vm.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if stored.StartedAt == nil {
		t.Fatal("stored StartedAt is nil")
	}
	want := remoteDevicePrepareCall{vm.ID, domain.VMRunInstanceID(vm.ID, *stored.StartedAt)}
	if got := f.prepareCalls(); len(got) != 1 || got[0] != want {
		t.Errorf("Prepare calls = %+v, want [%+v]", got, want)
	}

	mounts, removed := remoteDeviceStartConfig(rt)
	wantMount := domain.Mount{
		HostPath: fakeRemoteDeviceDir, ContainerPath: "/run/nexus/remote-devices",
		ReadOnly: true, NoSuid: true, NoDev: true, NoExec: true,
	}
	if len(mounts) != 1 || mounts[0] != wantMount {
		t.Errorf("mounts = %+v, want [%+v]", mounts, wantMount)
	}
	if slices.Contains(removed, domain.RemoteDeviceRuntimeDir) {
		t.Errorf("RemoveMounts = %v, want no %s", removed, domain.RemoteDeviceRuntimeDir)
	}
}

func TestStartVMRemoteDeviceRuntimePrepareError(t *testing.T) {
	f := &fakeRemoteDeviceRuntime{prepareErr: errors.New("prepare failed")}
	_, store, rt, vm := startVMWithRemoteDeviceRuntime(t, f)

	stored, err := store.Get(context.Background(), vm.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if stored.State != domain.VMStateRunning {
		t.Errorf("state = %q, want running", stored.State)
	}
	if got := f.prepareCalls(); len(got) != 1 {
		t.Errorf("Prepare calls = %+v, want one", got)
	}
	mounts, removed := remoteDeviceStartConfig(rt)
	if len(mounts) != 0 {
		t.Errorf("mounts = %+v, want none", mounts)
	}
	if !slices.Contains(removed, "/run/nexus/remote-devices") {
		t.Errorf("RemoveMounts = %v, want /run/nexus/remote-devices", removed)
	}
}

func TestStopVMRemoteDeviceRuntimeRemove(t *testing.T) {
	f := &fakeRemoteDeviceRuntime{}
	svc, _, _, vm := startVMWithRemoteDeviceRuntime(t, f)
	if got := f.removeCalls(); len(got) != 0 {
		t.Fatalf("Remove calls before stop = %v, want none", got)
	}

	if err := svc.StopVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := f.removeCalls(); !slices.Contains(got, vm.ID) {
		t.Errorf("Remove calls = %v, want %s", got, vm.ID)
	}
}

func TestDeleteVMRemoteDeviceRuntimeRemove(t *testing.T) {
	f := &fakeRemoteDeviceRuntime{}
	svc, _, _, vm := startVMWithRemoteDeviceRuntime(t, f)
	if got := f.removeCalls(); len(got) != 0 {
		t.Fatalf("Remove calls before delete = %v, want none", got)
	}

	// Deleting the running VM, so no earlier StopVM accounts for the call.
	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got := f.removeCalls(); !slices.Contains(got, vm.ID) {
		t.Errorf("Remove calls = %v, want %s", got, vm.ID)
	}
}

// A start the store could not record stops the task it started, and with it
// ends the run its remote device runtime directory was prepared for; a task
// that would not stop keeps it.
func TestStartVMUnrecordedRemoteDeviceRuntimeRemove(t *testing.T) {
	ctx := context.Background()
	f := &fakeRemoteDeviceRuntime{}
	rt := &hookRuntime{mockRuntime: newMockRuntime()}
	st := &failStateStore{mockStore: newMockStore()}
	svc := app.NewVMService(st, rt, &cni.NoopNetwork{}, app.WithRemoteDeviceEndpoints(f))
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "unrecorded", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	st.setFail(true)
	if err := svc.StartVM(ctx, vm.ID); err == nil {
		t.Fatal("start succeeded though the store failed")
	}
	if got := f.prepareCalls(); len(got) != 1 {
		t.Fatalf("Prepare calls = %+v, want one", got)
	}
	if got := f.removeCalls(); !slices.Contains(got, vm.ID) {
		t.Errorf("Remove calls = %v, want %s", got, vm.ID)
	}

	rt.mu.Lock()
	rt.stopErr = errors.New("task will not stop")
	rt.mu.Unlock()
	removes := len(f.removeCalls())
	if err := svc.StartVM(ctx, vm.ID); err == nil {
		t.Fatal("start succeeded though the store failed")
	}
	if got := f.removeCalls(); len(got) != removes {
		t.Errorf("Remove calls = %v: the directory of a still-running task was removed", got)
	}
}
