// SPDX-License-Identifier: Apache-2.0

package service_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// An engine a cloud broker refuses (host network, another netns, a bridge or named
// network) is never started on a broker: the job fails with engine_cloud_broker before
// the baseline server is touched. Its claim says so, so placement keeps it off a broker.
func TestEngineRefusedOnCloudBroker(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*domain.EngineSettings){
		"host":     func(s *domain.EngineSettings) { s.Network = "host" },
		"hostargs": func(s *domain.EngineSettings) { s.ExtraRunArgs = append(s.ExtraRunArgs, "--network", "host") },
		"netns":    func(s *domain.EngineSettings) { s.Network = "container:other" },
		"pod":      func(s *domain.EngineSettings) { s.ExtraRunArgs = append(s.ExtraRunArgs, "--pod", "p1") },
		"bridge":   func(s *domain.EngineSettings) { s.Network = "bridge" },
		"named":    func(s *domain.EngineSettings) { s.Network = "lan" },
		"default":  func(s *domain.EngineSettings) { s.Network = "" },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := engineEnv(t)
			set(e.cfg.Policy.Engines[domain.EngineLlamaServer])
			e.cfg.CloudBroker = true
			e.build()
			v, err := e.svc.Claims(context.Background(), []byte(e.doc("claim", eng1, 0, "fake")))
			if err != nil {
				t.Fatal(err)
			}
			if v.Job == nil || !v.Job.HostNetwork {
				t.Fatalf("claim of a refused engine: %+v", v.Job)
			}
			e.add("broker", eng1, 0)
			e.runAll()
			j := e.job("broker")
			eq(t, "state", j.State, domain.JobFailed)
			eq(t, "error", j.Error, domain.CodeEngineCloudBroker)
			eq(t, "starts", e.engineCount("start"), 0)
			eq(t, "stops of the baseline server", e.read("stops"), "")
		})
	}
}

// A pasta engine runs on a broker, and its claim does not ask to stay off one.
func TestPastaEngineClaimOnCloudBroker(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.cfg.Policy.Engines[domain.EngineLlamaServer].Network = "pasta"
	e.cfg.CloudBroker = true
	e.build()
	v, err := e.svc.Claims(context.Background(), []byte(e.doc("claim", eng1, 0, "fake")))
	if err != nil {
		t.Fatal(err)
	}
	if v.Job == nil || v.Job.HostNetwork {
		t.Fatalf("claim of a pasta engine: %+v", v.Job)
	}
}
