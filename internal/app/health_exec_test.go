// SPDX-License-Identifier: Apache-2.0
package app_test

import (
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
