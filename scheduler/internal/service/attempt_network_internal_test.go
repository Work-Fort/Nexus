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
