// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A job whose build profile runs in a cloud pool is cloud only when nothing in it runs on
// the machine: one that also starts a server engine is not cloud, so placement keeps it
// off a node with no local workloads. A stopped server starts nothing and stays cloud.
func TestCloudClaimWithServerEngine(t *testing.T) {
	r := &Runner{cfg: Config{Policy: &domain.Policy{
		Builds: &domain.BuildSettings{Profiles: map[string]*domain.BuildProfile{
			"cloud": {Runtime: "cloud:test"},
			"local": {Runtime: "podman"},
		}},
	}}}
	noLocal := domain.NodeScheduleState{Name: "broker", Taints: []domain.Taint{domain.TaintNoLocalWorkloads}}
	for name, tc := range map[string]struct {
		profile string
		server  domain.ServerSpec
		cloud   bool
	}{
		"cloud build":                 {profile: "cloud", cloud: true},
		"cloud build with engine":     {profile: "cloud", server: domain.ServerSpec{Engine: "llama-server"}},
		"cloud build, engine stopped": {profile: "cloud", server: domain.ServerSpec{Engine: "llama-server", Stopped: true}, cloud: true},
		"local build":                 {profile: "local"},
	} {
		t.Run(name, func(t *testing.T) {
			spec := &domain.JobSpec{Server: tc.server, Build: &domain.BuildSpec{Profile: tc.profile}}
			c := r.jobClaim(spec)
			if c.Cloud != tc.cloud {
				t.Fatalf("Cloud = %v, want %v", c.Cloud, tc.cloud)
			}
			if ok, _ := domain.LocalWorkloadsAdmits(noLocal, c.Cloud); ok != tc.cloud {
				t.Fatalf("no-local-workloads node admits = %v, want %v", ok, tc.cloud)
			}
		})
	}
}
