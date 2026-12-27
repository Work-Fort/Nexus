// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

type containerSteps struct{ domain.StepRunner }

func (containerSteps) RunsStepInContainer() bool { return true }

// A container step joins the attempt's namespace; a cloud step cannot and
// fails closed; without a bridged attempt nothing changes.
func TestAttemptStepNetwork(t *testing.T) {
	ns := ""
	r := &Runner{steps: containerSteps{}, attemptNetNS: func(string) string { return ns }}
	cmd := domain.StepCommand{Network: rootdomain.NetworkNone}
	if err := r.attemptStepNetwork("j", &cmd); err != nil || cmd.Network != rootdomain.NetworkNone || cmd.NetNSPath != "" {
		t.Fatalf("no attempt: %v %+v", err, cmd)
	}
	ns = "/run/netns/job-attempt-a"
	if err := r.attemptStepNetwork("j", &cmd); err == nil {
		t.Fatalf("network none was replaced with the attempt namespace: %+v", cmd)
	}
	cmd = domain.StepCommand{Network: rootdomain.NetworkDefault}
	if err := r.attemptStepNetwork("j", &cmd); err != nil || cmd.Network != rootdomain.NetworkNetNS || cmd.NetNSPath != ns {
		t.Fatalf("attempt: %v %+v", err, cmd)
	}
	cloud := domain.StepCommand{Remote: &domain.RemotePlan{}}
	if err := r.attemptStepNetwork("j", &cloud); err == nil {
		t.Fatal("cloud step joined the attempt namespace")
	}
	host := &Runner{steps: steprun.Runner{}, attemptNetNS: func(string) string { return ns }}
	if err := host.attemptStepNetwork("j", &domain.StepCommand{}); err == nil {
		t.Fatal("host step accepted")
	}
}

// An attempt that held bridges whose prepared reservation is gone when the
// job starts running fails its steps closed; endAll ends every attempt once.
func TestJobAttemptsExpiredAndEndAll(t *testing.T) {
	a := &jobAttempts{byJob: map[string]jobAttempt{}}
	ended := map[string]int{}
	// Like the real bridge host, the expired reservation is dropped, so
	// the attempt's namespace already reads "" when it is activated.
	a.put("bridged", jobAttempt{id: "att_1", activate: func() bool { return false },
		end: func(string) { ended["bridged"]++ }, netns: func() string { return "" }})
	// A local-only attempt is ended right after the attach, so activation
	// finds nothing to fail.
	a.put("local", jobAttempt{id: "att_2", activate: func() bool { return false },
		end: func(string) { ended["local"]++ }, netns: func() string { return "" }})
	a.end("local", "local devices only")
	a.put("live", jobAttempt{id: "att_3", activate: func() bool { return true },
		end: func(string) { ended["live"]++ }, netns: func() string { return "/run/netns/job-attempt-att_3" }})
	if a.activate("bridged") || a.activate("local") || !a.activate("live") {
		t.Fatal("activate results")
	}
	if a.failure("bridged") == nil {
		t.Fatal("expired bridged attempt did not fail")
	}
	if a.failure("local") != nil || a.failure("live") != nil {
		t.Fatal("attempt without lost bridges failed")
	}
	r := &Runner{steps: containerSteps{}, attempts: a, attemptNetNS: a.netNS}
	cmd := domain.StepCommand{}
	if err := r.attemptStepNetwork("bridged", &cmd); err == nil || cmd.NetNSPath != "" {
		t.Fatalf("step of an expired attempt allowed: %v %+v", err, cmd)
	}
	a.endAll("runner stopping")
	a.endAll("runner stopping")
	if ended["bridged"] != 1 || ended["local"] != 1 || ended["live"] != 1 {
		t.Fatalf("ended %v", ended)
	}
	if a.failure("bridged") != nil || a.netNS("live") != "" {
		t.Fatal("attempts left after endAll")
	}
}
