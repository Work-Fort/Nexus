// SPDX-License-Identifier: Apache-2.0

package service_test

import (
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// On a node that runs no local workloads (scheduler.local_workloads: false) an engine is
// never started, whatever placement did: the job fails with engine_no_local_workloads
// before the baseline server is touched.
func TestEngineRefusedWithNoLocalWorkloads(t *testing.T) {
	t.Parallel()
	e := engineEnv(t)
	e.cfg.Policy.Engines[domain.EngineLlamaServer].Network = "pasta" // a broker would run it
	e.cfg.CloudBroker = true
	e.cfg.NoLocalWorkloads = true
	e.build()
	e.add("broker-only", eng1, 0)
	e.runAll()
	j := e.job("broker-only")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeEngineNoLocalWorkloads)
	eq(t, "starts", e.engineCount("start"), 0)
	eq(t, "stops of the baseline server", e.read("stops"), "")
}
