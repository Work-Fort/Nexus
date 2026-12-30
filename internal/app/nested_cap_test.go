// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// vm:nested-containers allows nested containers on Kata, and never init mode
// on the host's kernel, which stays with vm:privileged.
func TestVMNestedContainersCapabilityAllowsKataNestedAndDeniesRuncInit(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()) // template scripts
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["nester", "own", "tagged", "legacy", "plain"], "capabilities": ["vm:launch"]},
		{"principals": ["nester"], "capabilities": ["vm:nested-containers"]},
		{"principals": ["own"], "capabilities": ["vm:nested-containers"], "vm_scope": {"owner": "self"}},
		{"principals": ["tagged"], "capabilities": ["vm:nested-containers"], "vm_scope": {"tags": ["boxes"]}},
		{"principals": ["legacy"], "capabilities": ["vm:privileged"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	newEnv := func(t *testing.T, defaultRuntime string) quotaEnv {
		e := newNestedEnv(t, defaultRuntime)
		e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
		return e
	}
	check := func(t *testing.T, what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", what, err, want)
		}
	}

	t.Run("create and import", func(t *testing.T) {
		for _, tc := range []struct {
			name, who, defaultRuntime string
			vm                        domain.CreateVMParams
			want                      error
		}{
			{"nested on Kata", "nester", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true}, nil},
			{"nested on Kata by default", "nester", kata, domain.CreateVMParams{NestedContainers: true}, nil},
			{"nested and init on Kata", "nester", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true, Init: true}, nil},
			{"nested and template on Kata", "nester", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true, TemplateName: "alpine-openrc"}, nil},
			{"init on runc", "nester", kata, domain.CreateVMParams{Runtime: runc, Init: true}, domain.ErrForbidden},
			{"init on runc by default", "nester", runc, domain.CreateVMParams{Init: true}, domain.ErrForbidden},
			{"template on runc", "nester", kata, domain.CreateVMParams{Runtime: runc, TemplateName: "alpine-openrc"}, domain.ErrForbidden},
			{"nested on runc", "nester", kata, domain.CreateVMParams{Runtime: runc, NestedContainers: true}, domain.ErrValidation},
			{"nested and init on runc", "nester", kata, domain.CreateVMParams{Runtime: runc, NestedContainers: true, Init: true}, domain.ErrValidation},
			{"own VM", "own", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true}, nil},
			{"matching tag", "tagged", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true, Tags: []string{"boxes"}}, nil},
			{"other tag", "tagged", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true, Tags: []string{"other"}}, domain.ErrForbidden},
			{"no tag", "tagged", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true}, domain.ErrForbidden},
			{"vm:privileged alone", "legacy", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true}, nil},
			{"vm:privileged init on runc", "legacy", kata, domain.CreateVMParams{Runtime: runc, Init: true}, nil},
			{"neither", "plain", runc, domain.CreateVMParams{Runtime: kata, NestedContainers: true}, domain.ErrForbidden},
		} {
			e := newEnv(t, tc.defaultRuntime)
			tc.vm.Name = "new"
			_, err := e.svc.CreateVM(as(tc.who), tc.vm)
			check(t, "create: "+tc.name, err, tc.want)
			if vms, _ := e.counts(t); (vms == 1) != (tc.want == nil) {
				t.Errorf("create: %s left %d VMs", tc.name, vms)
			}
			if tc.want == domain.ErrForbidden && err != nil {
				nested := tc.vm.NestedContainers
				if strings.Contains(err.Error(), domain.CapVMNestedContainers) != nested || !strings.Contains(err.Error(), domain.CapVMPrivileged) {
					t.Errorf("create: %s: the error names the wrong permission: %v", tc.name, err)
				}
			}
			if tc.vm.TemplateName != "" {
				continue // an archive has no template
			}
			e = newEnv(t, tc.defaultRuntime)
			_, err = e.svc.ImportVM(as(tc.who), archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "new", Tags: tc.vm.Tags,
				Runtime: tc.vm.Runtime, Init: tc.vm.Init, NestedContainers: tc.vm.NestedContainers}}, 0), false)
			check(t, "import: "+tc.name, err, tc.want)
		}
	})

	t.Run("existing VM", func(t *testing.T) {
		for _, tc := range []struct {
			name, who, runtime string
			init, nested       bool
			tag                string
			change, clone      error // of someone else's VM
		}{
			{"nested on Kata", "nester", kata, false, true, "boxes", nil, nil},
			{"init on runc", "nester", runc, true, false, "boxes", domain.ErrForbidden, domain.ErrForbidden},
			{"matching owner of the clone only", "own", kata, false, true, "boxes", domain.ErrForbidden, nil},
			{"matching tag, which a clone lacks", "tagged", kata, false, true, "boxes", nil, domain.ErrForbidden},
			{"other tag", "tagged", kata, false, true, "other", domain.ErrForbidden, domain.ErrForbidden},
			{"vm:privileged alone", "legacy", kata, false, true, "boxes", nil, nil},
		} {
			e := newEnv(t, kata)
			vm := e.addStopped(t, "box", tc.runtime, tc.init, tc.nested, tc.tag)
			ctx := as(tc.who)
			check(t, tc.name+": start", e.svc.StartVM(ctx, vm.ID), nil)
			check(t, tc.name+": stop", e.svc.StopVM(ctx, vm.ID), nil)
			check(t, tc.name+": restore", e.svc.RestoreSnapshot(ctx, vm.ID, "s"), nil)
			_, err := e.svc.CloneSnapshot(ctx, vm.ID, "s", "copy")
			check(t, tc.name+": clone", err, tc.clone)
			_, err = e.svc.UpdateImage(ctx, vm.ID, "other")
			check(t, tc.name+": image update", err, tc.change)
			// There is no such host, so an allowed migration fails otherwise.
			_, err = e.svc.MigrateVM(ctx, vm.ID, "", "http://127.0.0.1:0", false)
			if errors.Is(err, domain.ErrForbidden) != (tc.change != nil) {
				t.Errorf("%s: migrate: %v", tc.name, err)
			}
			if _, err := e.store.Get(context.Background(), vm.ID); err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
		}
	})
}
