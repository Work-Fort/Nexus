package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

// A baseline.manage=false host with engines must accept both "server":"stopped" and omitted
// "server" for needs_server:false main-lane jobs without halting on a missing baseline unit.
func TestUnmanagedBaselineMainLaneNoUnitFile(t *testing.T) {
	t.Parallel()
	e := envEngineEnv(t)
	e.cfg.BaselineUnmanaged = true
	e.cfg.UnitCheck = 1
	nt := e.cfg.Policy.Tools["fake"]
	nt.NoServer = true
	e.cfg.Policy.Tools["no-server"] = nt
	_ = os.Remove(filepath.Join(e.fake, "unit"))
	e.build()

	args, _ := json.Marshal([]string{"exp1", "--marker", e.marker, "--no-server", "--spans", "1"})
	e.submit(e.doc("stopped1", `"stopped"`, 0, "no-server", "--no-server", "--spans", "1"))
	e.submit(fmt.Sprintf(`{"id":"omitted1","owner":"tester","priority":0,"steps":[{"tool":"no-server","args":%s}]}`, args))
	e.runAll()

	for _, id := range []string{"stopped1", "omitted1"} {
		j := e.job(id)
		if j.State != domain.JobDone {
			t.Errorf("%s state = %s (err=%q detail=%q), want done", id, j.State, j.Error, j.Run.ErrorDetail)
		}
	}
	q, err := e.svc.Queue(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if q.Halted != "" {
		t.Fatalf("runner halted on unmanaged baseline: %s (%s)", q.Halted, q.HaltedDetail)
	}
}
