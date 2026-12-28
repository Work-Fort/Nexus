// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"fmt"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// A runtime policy revision stored in the database applies to VM quota checks at once, through
// the same live provider the HTTP middleware reads.
func TestQuotaFollowsRuntimePolicyHotSwap(t *testing.T) {
	e := newQuotaEnv(t, 1)
	e.openGate()
	holder := &auth.StorePolicyHolder{}
	if err := holder.SetRevision(1, []byte(fmt.Sprintf(quotaPolicy, 1))); err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(holder.Engine))

	if _, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "one", Cores: 1}); err != nil {
		t.Fatalf("first VM: %v", err)
	}
	_, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "two", Cores: 1})
	wantForbidden(t, "second VM under max_vms 1", err)

	if err := holder.SetRevision(2, []byte(fmt.Sprintf(quotaPolicy, 2))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "two", Cores: 1}); err != nil {
		t.Fatalf("second VM after the policy swap: %v", err)
	}
}
