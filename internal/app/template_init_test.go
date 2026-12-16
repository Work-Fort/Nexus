// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// countingNetwork counts the networks that were set up.
type countingNetwork struct {
	cni.NoopNetwork
	setups int
}

func (n *countingNetwork) Setup(ctx context.Context, id string, opts ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	n.setups++
	return n.NoopNetwork.Setup(ctx, id, opts...)
}

func TestTemplateTurnsOnInit(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TMPDIR", t.TempDir())
	for _, tc := range []struct {
		name, template, want string // want is the template used, "" without init
		init                 bool
	}{
		{"template", "other", "tpl-other", false},
		{"template by ID", "tpl-other", "tpl-other", false},
		{"template and init", "other", "tpl-other", true},
		{"init", "", "tpl-alpine", true},
		{"neither", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, rt, templates := newMockStore(), newMockRuntime(), newMockTemplateStore()
			rt.detectDistro = "alpine"
			templates.templates["tpl-alpine"] = &domain.Template{ID: "tpl-alpine", Name: "alpine", Distro: "alpine", Script: "exec /sbin/init"}
			templates.templates["tpl-other"] = &domain.Template{ID: "tpl-other", Name: "other", Distro: "other", Script: "exec /sbin/init"}
			svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithTemplateStore(templates))
			made, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Init: tc.init, TemplateName: tc.template})
			if err != nil {
				t.Fatal(err)
			}
			vm, err := store.Get(ctx, made.ID)
			if err != nil {
				t.Fatal(err)
			}
			if on := tc.want != ""; vm.Init != on || vm.TemplateID != tc.want || (rt.initScript != "") != on {
				t.Errorf("init %v, template %q, script %q; want template %q", vm.Init, vm.TemplateID, rt.initScript, tc.want)
			}
		})
	}
}

func TestUnusableTemplateLeavesNothing(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TMPDIR", t.TempDir())
	for _, tc := range []struct {
		name, template, message string
		opts                    []func(*app.VMService)
	}{
		{"unknown", "nope", `"nope"`, []func(*app.VMService){app.WithTemplateStore(newMockTemplateStore())}},
		{"blank", " ", `" "`, []func(*app.VMService){app.WithTemplateStore(newMockTemplateStore())}},
		{"templates not enabled", "nope", "not enabled", nil},
	} {
		for _, init := range []bool{false, true} {
			store, network := newMockStore(), &countingNetwork{}
			svc := app.NewVMService(store, newMockRuntime(), network, tc.opts...)
			_, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Init: init, TemplateName: tc.template})
			if !errors.Is(err, domain.ErrValidation) || errors.Is(err, domain.ErrNotFound) || !strings.Contains(err.Error(), tc.message) {
				t.Errorf("%s, init %v: %v", tc.name, init, err)
			}
			vms, err := store.List(ctx, domain.VMFilter{})
			if err != nil || len(vms) != 0 || network.setups != 0 {
				t.Errorf("%s, init %v: left %d VMs and %d networks, %v", tc.name, init, len(vms), network.setups, err)
			}
		}
	}
	if scripts, _ := filepath.Glob(filepath.Join(os.TempDir(), "nexus-init", "*")); len(scripts) != 0 {
		t.Errorf("left scripts %v", scripts)
	}
}

func TestTemplateNeedsPrivileged(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	for _, tc := range []struct {
		defaultRuntime, runtime string
		needs                   bool
	}{{kata, runc, true}, {runc, "", true}, {runc, kata, false}, {kata, "", false}} {
		for who, privileged := range map[string]bool{"plain": false, "full": true, "own": true, "tagged": false} {
			e := newNestedEnv(t, tc.defaultRuntime)
			_, err := e.svc.CreateVM(as(who), domain.CreateVMParams{Name: "new", Runtime: tc.runtime, TemplateName: "alpine-openrc"})
			want := privileged || !tc.needs
			if (err == nil) != want || (err != nil && !errors.Is(err, domain.ErrForbidden)) {
				t.Errorf("%s on %+v: %v, want allowed = %v", who, tc, err, want)
			}
			if vms, _ := e.counts(t); (vms == 1) != want {
				t.Errorf("%s on %+v: %d VMs", who, tc, vms)
			}
		}
	}
}
