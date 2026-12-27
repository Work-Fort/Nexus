// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// A job-attempt target needs a target node like a VM target; an expired
// reservation never leases.
func TestLeaseAttachBinderFailsClosed(t *testing.T) {
	m := New(Options{})
	defer m.Close()
	bind := m.LeaseAttachBinder(func(context.Context) *nexusv1.PeerCallerIdentity { return nil })
	job := AttachBinding{DeviceID: "d", WorkerPrincipal: "w", Target: AttachTarget{JobID: "j", AttemptID: "a"}}
	if _, err := bind(context.Background(), AttachBindRequest{RequestID: "r", Binding: job, ExpiresAt: time.Now().Add(time.Minute)}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("job target without node err = %v, want ErrValidation", err)
	}
	job.CallerOrigin = "node-b"
	if _, err := bind(context.Background(), AttachBindRequest{RequestID: "r", Binding: job, ExpiresAt: time.Now().Add(time.Minute)}); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("job target missing device err = %v, want ErrRemoteDeviceNotFound", err)
	}
	vm := AttachBinding{DeviceID: "d", CallerOrigin: "node-b", WorkerPrincipal: "w", Target: AttachTarget{VMID: "v", VMInstanceID: "i"}}
	if _, err := bind(context.Background(), AttachBindRequest{RequestID: "r", Binding: vm, ExpiresAt: time.Now().Add(-time.Second)}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expired err = %v, want ErrConflict", err)
	}
	if _, err := bind(context.Background(), AttachBindRequest{RequestID: "r", Binding: vm, ExpiresAt: time.Now().Add(time.Minute)}); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("missing device err = %v, want ErrRemoteDeviceNotFound", err)
	}
}

// The device-use check never takes the owner-lend shortcut.
func TestCheckDeviceUseForMissingDevice(t *testing.T) {
	m := New(Options{})
	defer m.Close()
	if err := m.CheckDeviceUseFor(context.Background(), "nope", "w"); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("err = %v", err)
	}
}
