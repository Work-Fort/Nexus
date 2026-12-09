package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// With baseline.manage false the daemon never stops, restarts or rewrites the baseline server:
// an engine job runs and ends with no restart and no stop of the model server, and a job that
// would change the server's unit is refused at submit.
func TestUnmanagedBaselineIsNeverTouched(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.cfg.BaselineUnmanaged = true
	e.build()
	before := e.restarts()
	if _, err := e.svc.Submit(context.Background(), []byte(e.doc("var1", `{"flags":{"--log-level":"debug"}}`, 0, "fake", "--spans", "1"))); err == nil || !strings.Contains(err.Error(), "baseline.manage") {
		t.Errorf("a variant job on an unmanaged baseline: %v", err)
	}
	e.add("eng1", env1, 5, "--spans", "2", "--sleep", "0.2")
	e.runAll()
	eq(t, "state", e.job("eng1").State, domain.JobDone)
	if got := e.restarts(); len(got) != len(before) {
		t.Errorf("the baseline server was restarted: %v", got)
	}
	if st := strings.TrimSpace(e.read("state")); st == "inactive" {
		t.Errorf("the baseline server was stopped")
	}
}
