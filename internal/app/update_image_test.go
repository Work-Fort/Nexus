// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// takeOps returns the lifecycle calls since the last call.
func (m *mockRuntime) takeOps() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ops := m.opOrder
	m.opOrder = nil
	return ops
}

func (m *mockRuntime) imageOf(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.images[id]
}

// withImages makes the runtime's images either present on the host or pullable.
// Any other image can't be used.
func (m *mockRuntime) withImages(local, remote []string) {
	m.createImageErrs = map[string]error{}
	for _, image := range remote {
		m.createImageErrs[image] = errors.New("not on the host")
	}
	m.checkCreateFn = func(image string) error {
		if slices.Contains(local, image) {
			return nil
		}
		if !slices.Contains(remote, image) {
			return fmt.Errorf("pull image %s: %w", image, domain.ErrValidation)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.createImageErrs, image) // pulled
		return nil
	}
}

// stopNow stops VM id, whose process exits as soon as it is asked to.
func (e *stopEnv) stopNow(id string) {
	e.t.Helper()
	e.rt.signalFn = func() error { e.rt.exit(id); return nil }
	if err := e.svc.StopVM(context.Background(), id); err != nil {
		e.t.Fatal(err)
	}
}

func TestUpdateImage(t *testing.T) {
	ctx := context.Background()
	for _, image := range []string{"local", "remote"} {
		t.Run(image, func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{})
			e.stopNow(id)
			e.rt.withImages([]string{"local"}, []string{"remote"})
			e.rt.takeOps()
			vm, err := e.svc.UpdateImage(ctx, id, image)
			if err != nil {
				t.Fatal(err)
			}
			if vm.Image != image || e.get(id).Image != image || e.rt.imageOf(id) != image {
				t.Errorf("returned %q, stored %q, container %q", vm.Image, e.get(id).Image, e.rt.imageOf(id))
			}
			if ops := e.rt.takeOps(); !slices.Equal(ops, []string{"delete", "create"}) {
				t.Errorf("ops = %v", ops)
			}
			if err := e.svc.StartVM(ctx, id); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An image that can't be used leaves the VM as it was, pending restart included.
func TestUpdateImage_UnusableImageChangesNothing(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	old := e.get(id).Image
	e.crash(id)
	e.rt.withImages(nil, nil)
	e.rt.takeOps()
	if _, err := e.svc.UpdateImage(ctx, id, "typo"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want the image error", err)
	}
	if ops := e.rt.takeOps(); len(ops) != 0 {
		t.Errorf("ops = %v, want none", ops)
	}
	if got := e.get(id).Image; got != old || e.rt.imageOf(id) != old {
		t.Errorf("stored %q, container %q, want %q", got, e.rt.imageOf(id), old)
	}
	e.wantRestartAfter(id, 5*time.Second)
	e.stopNow(id)
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatalf("start after the failed update: %v", err)
	}
}

// So does an image that no init script fits.
func TestUpdateImage_NoInitScriptChangesNothing(t *testing.T) {
	ctx := context.Background()
	e := newInitEnv(t, runcRuntime, "#!/bin/sh\nexec /sbin/init", app.MetricsConfig{})
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Init: true})
	if err != nil {
		t.Fatal(err)
	}
	script := takeScript(t, vm.ID)
	e.runtime.detectDistro = "other"
	e.runtime.takeOps()
	if _, err := e.svc.UpdateImage(ctx, vm.ID, "new"); err == nil || !strings.Contains(err.Error(), "init script") {
		t.Fatalf("err = %v, want one about the init script", err)
	}
	if ops := e.runtime.takeOps(); len(ops) != 0 {
		t.Errorf("ops = %v, want none", ops)
	}
	e.runtime.detectDistro = "alpine"
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if got := takeScript(t, vm.ID); got != script {
		t.Errorf("script = %q, want %q", got, script)
	}
}

func TestUpdateImage_CreateFailureRestoresOldImage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		oldErr   error // from creating the container from the old image again
		wantText string
	}{
		{"restored", nil, "created from the old image img again"},
		{"not restored", errors.New("gone"), "has no container now"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{Image: "img"})
			e.stopNow(id)
			boom := errors.New("boom")
			e.rt.createImageErrs = map[string]error{"new": boom, "img": tc.oldErr}
			e.rt.takeOps()
			_, err := e.svc.UpdateImage(context.Background(), id, "new")
			if !errors.Is(err, boom) || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("err = %v, want boom and %q", err, tc.wantText)
			}
			if ops := e.rt.takeOps(); !slices.Equal(ops, []string{"delete", "create", "recreate"}) {
				t.Errorf("ops = %v", ops)
			}
			if got := e.get(id).Image; got != "img" {
				t.Errorf("stored image = %q", got)
			}
			if tc.oldErr == nil && e.rt.imageOf(id) != "img" {
				t.Errorf("container image = %q", e.rt.imageOf(id))
			}
		})
	}
}

// A caller that gives up once the old container is gone gets the update anyway.
func TestUpdateImage_CallerGivesUp(t *testing.T) {
	e := newCrashEnv(t)
	id := e.run(domain.CreateVMParams{})
	e.stopNow(id)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The last step before the delete.
	e.rt.checkCreateFn = func(string) error { cancel(); return nil }
	if _, err := e.svc.UpdateImage(ctx, id, "new"); err != nil {
		t.Fatal(err)
	}
	if got := e.get(id).Image; got != "new" || e.rt.imageOf(id) != "new" {
		t.Errorf("stored %q, container %q", got, e.rt.imageOf(id))
	}
}
