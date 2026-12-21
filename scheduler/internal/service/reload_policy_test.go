// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// ReloadPolicy makes a new tool available to Submit at once and leaves a queued job alone.
func TestReloadPolicyAddsToolForNewSubmissions(t *testing.T) {
	e := newEnv(t)
	e.add("before", ram16, 0)

	if _, err := e.svc.Submit(t.Context(), []byte(e.doc("late", ram16, 0, "later"))); err == nil {
		t.Fatal("a tool the policy lacks must be refused")
	}
	next := testkit.Policy(1)
	next.ServerBaseURL = e.cfg.Policy.ServerBaseURL
	next.Tools["later"] = testkit.FakeTool(true)
	e.svc.ReloadPolicy(next)
	e.svc.ReloadPolicy(nil) // ignored
	e.submit(e.doc("late", ram16, 0, "later"))
	if e.job("before").State == domain.JobFailed {
		t.Error("a job submitted before the reload must be unaffected")
	}
}
