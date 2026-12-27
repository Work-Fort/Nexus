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

// Job-attempt targets fail closed until the target node binds typed job
// bridges; an expired reservation never leases.
func TestLeaseAttachBinderFailsClosed(t *testing.T) {
	m := New(Options{})
	defer m.Close()
	bind := m.LeaseAttachBinder(func(context.Context) *nexusv1.PeerCallerIdentity { return nil })
	job := AttachBinding{DeviceID: "d", WorkerPrincipal: "w", Target: AttachTarget{JobID: "j", AttemptID: "a"}}
	if _, err := bind(context.Background(), AttachBindRequest{RequestID: "r", Binding: job, ExpiresAt: time.Now().Add(time.Minute)}); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("job target err = %v, want ErrUnavailable", err)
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
