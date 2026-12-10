// SPDX-License-Identifier: Apache-2.0

// Package systemd manages local transient systemd user units directly over D-Bus via
// coreos/go-systemd/v22 without shelling out to systemd-run or systemctl.
package systemd

import (
	"context"
	"fmt"
	"strings"

	"github.com/coreos/go-systemd/v22/dbus"
)

// UnitConn abstracts the subset of *dbus.Conn used to manage local user units.
type UnitConn interface {
	StartTransientUnitContext(ctx context.Context, name, mode string, properties []dbus.Property, ch chan<- string) (int, error)
	StopUnitContext(ctx context.Context, name, mode string, ch chan<- string) (int, error)
	ResetFailedUnitContext(ctx context.Context, name string) error
	GetUnitPropertyContext(ctx context.Context, unit, propertyName string) (*dbus.Property, error)
	Close()
}

// UserManager manages local systemd user units via D-Bus.
type UserManager struct {
	Dial func(ctx context.Context) (UnitConn, error)
}

func (m *UserManager) conn(ctx context.Context) (UnitConn, error) {
	if m.Dial != nil {
		return m.Dial(ctx)
	}
	return dbus.NewUserConnectionContext(ctx)
}

// StartTransient starts a transient service unit running argv cleanly via D-Bus.
func (m *UserManager) StartTransient(ctx context.Context, unitName string, argv []string, extraProps ...dbus.Property) error {
	if len(argv) == 0 {
		return fmt.Errorf("transient unit %q requires non-empty argv", unitName)
	}
	if !strings.HasSuffix(unitName, ".service") {
		unitName += ".service"
	}
	c, err := m.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	_ = c.ResetFailedUnitContext(ctx, unitName)

	props := []dbus.Property{
		dbus.PropDescription("Nexus transient workload unit " + unitName),
		dbus.PropType("exec"),
		dbus.PropExecStart(argv, false),
	}
	props = append(props, extraProps...)

	done := make(chan string, 1)
	if _, err := c.StartTransientUnitContext(ctx, unitName, "replace", props, done); err != nil {
		return fmt.Errorf("start transient unit %s: %w", unitName, err)
	}
	select {
	case res := <-done:
		if res != "done" {
			return fmt.Errorf("start transient unit %s job result: %s", unitName, res)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stop stops unitName over D-Bus and waits for the job completion status.
func (m *UserManager) Stop(ctx context.Context, unitName string) error {
	if !strings.HasSuffix(unitName, ".service") {
		unitName += ".service"
	}
	c, err := m.conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	done := make(chan string, 1)
	if _, err := c.StopUnitContext(ctx, unitName, "replace", done); err != nil {
		return fmt.Errorf("stop unit %s: %w", unitName, err)
	}
	select {
	case res := <-done:
		if res != "done" && res != "canceled" {
			return fmt.Errorf("stop unit %s job result: %s", unitName, res)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ActiveState returns unitName's ActiveState property ("active", "inactive", "failed", etc.).
func (m *UserManager) ActiveState(ctx context.Context, unitName string) (string, error) {
	if !strings.HasSuffix(unitName, ".service") {
		unitName += ".service"
	}
	c, err := m.conn(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close()

	prop, err := c.GetUnitPropertyContext(ctx, unitName, "ActiveState")
	if err != nil {
		return "", err
	}
	s, _ := prop.Value.Value().(string)
	return s, nil
}
