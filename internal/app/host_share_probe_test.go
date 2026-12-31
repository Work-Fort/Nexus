// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// hungShareSvc returns a service with a VM whose host share's stat blocks until
// the test ends, and the number of stats begun.
func hungShareSvc(t *testing.T) (*app.VMService, *domain.VM, *atomic.Int32) {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var stats atomic.Int32
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(newMockDriveStore(), newMockStorage()),
		app.WithHostPathTimeout(10*time.Millisecond),
		app.WithHostPathStat(func(string) (os.FileInfo, error) {
			stats.Add(1)
			<-release
			return nil, nil
		}),
		app.WithConfig(app.VMServiceConfig{HostShares: []domain.HostShare{
			{Name: "nfs", HostPath: "/srv/nfs", ContainerPath: "/nfs"},
		}}))
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "hung", Shares: []string{"nfs"}})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	return svc, vm, &stats
}

// promptly runs f and fails the test if it doesn't return.
func promptly(t *testing.T, what string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s hangs", what)
		return nil
	}
}

func wantUnresponsive(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrUnavailable) || !strings.Contains(err.Error(), `host share "nfs" host_path "/srv/nfs" is unresponsive`) {
		t.Fatalf("%s: err = %v, want ErrUnavailable naming the share", what, err)
	}
}

func TestStartVMHungHostShareFailsFastAndDoesNotWedgeDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, vm, stats := hungShareSvc(t)

	for range 3 {
		wantUnresponsive(t, "StartVM", promptly(t, "StartVM", func() error { return svc.StartVM(ctx, vm.ID) }))
	}
	if n := stats.Load(); n != 1 {
		t.Errorf("%d stats begun, want retries to join the one that is stuck", n)
	}
	if err := promptly(t, "DeleteVM", func() error { return svc.DeleteVM(ctx, vm.ID) }); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}
}

func TestRecreateContainerHungHostShareFailsFast(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, vm, _ := hungShareSvc(t)
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1G", MountPath: "/data"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}

	wantUnresponsive(t, "AttachDrive", promptly(t, "AttachDrive", func() error { return svc.AttachDrive(ctx, d.ID, vm.ID) }))
	wantUnresponsive(t, "UpdateImage", promptly(t, "UpdateImage", func() error {
		_, err := svc.UpdateImage(ctx, vm.ID, "alpine:3.20")
		return err
	}))
	if err := promptly(t, "DeleteVM", func() error { return svc.DeleteVM(ctx, vm.ID) }); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}
}
