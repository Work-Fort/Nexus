// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/internal/protosample"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudwire"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// A cloud build's job.started and job.finished say which runtime and pool ran it, in the
// Proto wire form; its status carries the remote object with the pool, provider and task.
func TestCloudBuildEventsNameRuntimeAndPool(t *testing.T) {
	be := newBuildEnv(t, 4)
	be.prof.Wrapper = nil
	be.prof.Image = "registry.example/app@sha256:" + strings.Repeat("a", 64)
	be.prof.Runtime = "cloud:test"
	rt := cloudfake.NewRuntime("test")
	st := cloudfake.NewStore()
	rr := &steprun.RemoteRunner{Pool: "test", Provider: "fake-batch", Runtime: rt, Store: st, Prefix: "pfx", ClusterID: "cluster-0123456789",
		Poll: time.Millisecond, AdoptWait: 50 * time.Millisecond, LogGrace: 50 * time.Millisecond}
	be.steps = &steprun.Mux{Base: be.cmds, Remote: map[string]*steprun.RemoteRunner{"test": rr}}
	log := &eventLog{}
	be.events = log
	be.build()

	task := steprun.CloudTaskName(rr.ClusterID, "c1")
	driveTask(t, rt, st, rr, task, []int{0, 0})
	be.submit(be.buildDoc("c1", be.commits[1]))
	be.run(be.is("c1", domain.JobDone), nil)

	evs, _ := log.of("c1")
	var started *nexusv1.JobStarted
	var finished *nexusv1.JobFinished
	for _, ev := range evs {
		switch m := ev.Payload.(type) {
		case *nexusv1.JobStarted:
			started = m
		case *nexusv1.JobFinished:
			finished = m
		}
	}
	if started.GetRuntime() != "cloud:test" || started.GetCloudPool() != "test" {
		t.Errorf("job.started runtime %q pool %q", started.GetRuntime(), started.GetCloudPool())
	}
	if finished.GetRuntime() != "cloud:test" || finished.GetCloudPool() != "test" {
		t.Errorf("job.finished runtime %q pool %q", finished.GetRuntime(), finished.GetCloudPool())
	}
	sameShapeAsSample(t, "job.started", started, "nexus/v1/job_started_cloud.json")
	sameShapeAsSample(t, "job.finished", finished, "nexus/v1/job_finished_cloud.json")

	j := be.job("c1")
	rem := j.Run.Build.Remote
	if rem == nil || rem.Pool != "test" || rem.Provider != "fake-batch" || rem.TaskName != task {
		t.Fatalf("remote: %+v", rem)
	}
	// the job status JSON carries it under run.build.remote in the Proto wire form
	raw, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Run struct {
			Build struct {
				Runtime string          `json:"runtime"`
				Remote  json.RawMessage `json:"remote"`
			} `json:"build"`
		} `json:"run"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Run.Build.Runtime != "cloud:test" {
		t.Errorf("run.build.runtime = %q", doc.Run.Build.Runtime)
	}
	want, _ := wire.Marshal(cloudwire.JobRemote(rem))
	if string(doc.Run.Build.Remote) != string(want) {
		t.Errorf("run.build.remote = %s, want %s", doc.Run.Build.Remote, want)
	}
}

// A local build's events carry no runtime and no pool, and its status no remote object.
func TestLocalBuildEventsHaveNoRuntimeOrPool(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	log := &eventLog{}
	be.events = log
	be.build()
	be.submit(be.buildDoc("b1", be.commits[1], `"package":"server"`))
	be.run(be.is("b1", domain.JobDone), nil)
	evs, _ := log.of("b1")
	for _, ev := range evs {
		switch m := ev.Payload.(type) {
		case *nexusv1.JobStarted:
			if m.GetRuntime() != "" || m.GetCloudPool() != "" {
				t.Errorf("job.started: runtime %q pool %q", m.GetRuntime(), m.GetCloudPool())
			}
		case *nexusv1.JobFinished:
			if m.GetRuntime() != "" || m.GetCloudPool() != "" {
				t.Errorf("job.finished: runtime %q pool %q", m.GetRuntime(), m.GetCloudPool())
			}
		}
	}
	if r := be.job("b1").Run.Build.Remote; r != nil {
		t.Errorf("remote on a local job: %+v", r)
	}
}

// sameShapeAsSample checks that m's wire form has every key of the Proto sample, each with
// the same JSON type.
func sameShapeAsSample(t *testing.T, what string, m proto.Message, sample string) {
	t.Helper()
	b, err := wire.Marshal(m)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	protosample.SameShape(t, what, protosample.Load(t, sample), got)
}
