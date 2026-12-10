// SPDX-License-Identifier: Apache-2.0
package systemd

import (
	"context"
	"testing"

	"github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
)

type fakeUnitConn struct {
	started    string
	stopped    string
	resetCount int
	active     string
}

func (f *fakeUnitConn) StartTransientUnitContext(_ context.Context, name, _ string, _ []dbus.Property, ch chan<- string) (int, error) {
	f.started = name
	f.active = "active"
	ch <- "done"
	return 1, nil
}

func (f *fakeUnitConn) StopUnitContext(_ context.Context, name, _ string, ch chan<- string) (int, error) {
	f.stopped = name
	f.active = "inactive"
	ch <- "done"
	return 2, nil
}

func (f *fakeUnitConn) ResetFailedUnitContext(_ context.Context, _ string) error {
	f.resetCount++
	return nil
}

func (f *fakeUnitConn) GetUnitPropertyContext(_ context.Context, _, prop string) (*dbus.Property, error) {
	if prop == "ActiveState" {
		return &dbus.Property{Name: "ActiveState", Value: godbus.MakeVariant(f.active)}, nil
	}
	return &dbus.Property{Name: prop}, nil
}

func (*fakeUnitConn) Close() {}

func TestUserManager_StartStopAndActiveState(t *testing.T) {
	t.Parallel()
	conn := &fakeUnitConn{}
	mgr := &UserManager{Dial: func(context.Context) (UnitConn, error) { return conn, nil }}

	ctx := context.Background()
	if err := mgr.StartTransient(ctx, "nexus-test", []string{"/bin/true"}); err != nil {
		t.Fatalf("StartTransient: %v", err)
	}
	if conn.started != "nexus-test.service" || conn.resetCount != 1 {
		t.Fatalf("unexpected start state: %+v", conn)
	}
	st, err := mgr.ActiveState(ctx, "nexus-test")
	if err != nil || st != "active" {
		t.Fatalf("ActiveState = (%q, %v), want active", st, err)
	}
	if err := mgr.Stop(ctx, "nexus-test"); err != nil || conn.stopped != "nexus-test.service" {
		t.Fatalf("Stop: err=%v stopped=%q", err, conn.stopped)
	}
}
