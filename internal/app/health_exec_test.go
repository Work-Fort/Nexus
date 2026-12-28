// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// A health check that runs a command runs it in the VM, so creating or
// importing a VM with one needs vm:exec on that VM, as setting it later does.
// An HTTP check needs only the right to create the VM.
func TestNewVMHealthCommandNeedsExec(t *testing.T) {
	e := newQuotaEnv(t, 0)
	e.openGate()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["launch", "both", "split"], "capabilities": ["vm:launch"]},
		{"principals": ["both"], "capabilities": ["vm:exec"]},
		{"principals": ["split"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["agent"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	httpCheck := &domain.HealthCheck{HTTP: &domain.HTTPHealthCheck{Port: 80}}
	command := &domain.HealthCheck{Command: []string{"true"}}
	n := 0
	for _, tc := range []struct {
		as    string
		tags  []string
		check *domain.HealthCheck
		ok    bool
	}{
		{"launch", nil, httpCheck, true},
		{"launch", nil, command, false},
		{"both", nil, command, true},
		{"split", []string{"agent"}, command, true},
		{"split", []string{"web"}, command, false},
		{"split", []string{"web"}, httpCheck, true},
	} {
		check := *tc.check
		for _, path := range []string{"create", "import"} {
			n++
			name := "vm-" + string(rune('a'+n))
			var err error
			if path == "create" {
				_, err = e.svc.CreateVM(as(tc.as), domain.CreateVMParams{Name: name, Tags: tc.tags, HealthCheck: &check})
			} else {
				_, err = e.svc.ImportVM(as(tc.as), archive(t, app.ExportManifest{VM: app.ManifestVM{
					Name: name, Image: "alpine", Tags: tc.tags, HealthCheck: &check}}, 0), false)
			}
			if tc.ok && err != nil {
				t.Errorf("%s %s with tags %v and %+v: %v", tc.as, path, tc.tags, check, err)
			}
			if !tc.ok && !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("%s %s with tags %v and %+v: err = %v, want forbidden", tc.as, path, tc.tags, check, err)
			}
		}
	}
}

// A clone keeps its source's health check and gets no tags, so cloning a VM
// whose check runs a command needs vm:exec on the untagged clone.
func TestCloneHealthCommandNeedsExec(t *testing.T) {
	e := newQuotaEnv(t, 0)
	e.openGate()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["launch", "both", "split"], "capabilities": ["vm:launch"]},
		{"principals": ["both"], "capabilities": ["vm:exec"]},
		{"principals": ["split"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["agent"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	sources := map[string]*domain.VM{}
	for name, check := range map[string]*domain.HealthCheck{
		"probed": {HTTP: &domain.HTTPHealthCheck{Port: 80}},
		"run":    {Command: []string{"true"}},
	} {
		vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: name, Owner: "someone", Tags: []string{"agent"}, HealthCheck: check})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.CreateSnapshot(context.Background(), vm.ID, "s"); err != nil {
			t.Fatal(err)
		}
		sources[name] = vm
	}
	n := 0
	for _, tc := range []struct {
		as, source string
		ok         bool
	}{
		{"launch", "probed", true},
		{"launch", "run", false},
		{"both", "run", true},
		// The clone drops the source's "agent" tag, so exec scoped to it
		// does not cover the clone.
		{"split", "run", false},
		{"split", "probed", true},
	} {
		n++
		clone, err := e.svc.CloneSnapshot(as(tc.as), sources[tc.source].ID, "s", "clone-"+string(rune('a'+n)))
		if tc.ok && err != nil {
			t.Errorf("%s clones %s: %v", tc.as, tc.source, err)
		}
		if !tc.ok && !errors.Is(err, domain.ErrForbidden) {
			t.Errorf("%s clones %s: err = %v, want forbidden", tc.as, tc.source, err)
		}
		if tc.ok && err == nil && (clone.HealthCheck == nil) {
			t.Errorf("%s clones %s: clone lost its health check", tc.as, tc.source)
		}
	}
}

// A cluster peer migrating a VM brings the VM's health check along, whatever
// the check runs: the VM's owner set it where the VM was. A non-peer
// certificate with the same subject is checked like any caller.
func TestPeerImportKeepsHealthCommand(t *testing.T) {
	e := newQuotaEnv(t, 0)
	e.openGate()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["node-b", "peer:192.0.2.10"], "capabilities": ["vm:launch"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	command := &domain.HealthCheck{Command: []string{"true"}}
	for i, tc := range []struct {
		name   string
		caller auth.Principal
		ok     bool
	}{
		{"peer certificate", peerCert, true},
		{"peer token", peerToken, true},
		{"agent certificate", agentCert, false},
	} {
		name := "moved-" + string(rune('a'+i))
		ctx := auth.WithPrincipal(context.Background(), tc.caller)
		_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{Version: 1, VM: app.ManifestVM{
			Name: name, Image: "alpine", Owner: "alice", HealthCheck: command}}, 0), false)
		if !tc.ok {
			if !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("%s: err = %v, want forbidden", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got, err := e.svc.GetVM(context.Background(), name)
		if err != nil {
			t.Fatal(err)
		}
		if got.HealthCheck == nil || len(got.HealthCheck.Command) != 1 || got.HealthCheck.Command[0] != "true" {
			t.Errorf("%s: imported health check = %+v, want the command kept", tc.name, got.HealthCheck)
		}
	}
}
