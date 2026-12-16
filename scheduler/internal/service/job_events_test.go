// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// eventLog is a job event sink that keeps every event.
type eventLog struct {
	mu     sync.Mutex
	events []domain.JobEvent
}

func (l *eventLog) Emit(_ context.Context, ev domain.JobEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
	return nil
}

// of returns the events of one job, and their types joined by spaces.
func (l *eventLog) of(job string) ([]domain.JobEvent, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []domain.JobEvent
	var types []string
	for _, ev := range l.events {
		if ev.Data["job_id"] == job {
			out = append(out, ev)
			types = append(types, ev.Type)
		}
	}
	return out, strings.Join(types, " ")
}

// A failed job sends submitted, started, step_finished (with the exit code) and finished
// (failed, with its error). Its requeue keeps the labels and sends submitted with retry_of.
// A pending job that is cancelled sends finished with the error cancelled.
func TestJobEventsFollowAJobItsRequeueAndACancel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	log := &eventLog{}
	e.events = log
	e.build()
	doc := `{"id":"f1","owner":"tester","lane":"background","labels":{"flow/item":"wi_9"},"steps":[{"tool":"fetch","args":["exp1","--ignore-server","--exit","3"]}]}`
	e.submit(doc)
	e.run(e.is("f1", domain.JobFailed), nil)
	evs, types := log.of("f1")
	eq(t, "types", types, "job.submitted job.started job.step_finished job.finished")
	for _, ev := range evs {
		if ev.Labels["flow/item"] != "wi_9" || ev.Data["owner"] != "tester" {
			t.Errorf("%s: labels %v data %v", ev.Type, ev.Labels, ev.Data)
		}
	}
	step := evs[2].Data
	if step["step_index"] != 0 || step["exit_code"] != 3 || step["outcome"] != domain.OutcomeFailed || step["tool"] != "fetch" {
		t.Errorf("step_finished: %v", step)
	}
	fin := evs[3].Data
	if fin["state"] != "failed" || fin["error"] == "" {
		t.Errorf("finished: %v", fin)
	}
	if links, _ := fin["links"].(map[string]string); links["api"] != "/v1/jobs/f1" {
		t.Errorf("relative links without public_url: %v", fin["links"])
	}

	again, err := e.svc.Requeue(context.Background(), "f1")
	if err != nil {
		t.Fatal(err)
	}
	if again.Spec.Labels["flow/item"] != "wi_9" || e.job(again.ID).Spec.Labels["flow/item"] != "wi_9" {
		t.Errorf("the requeued job lost its labels: %v", e.job(again.ID).Spec.Labels)
	}
	evs, types = log.of(again.ID)
	if types != "job.submitted" || evs[0].Data["retry_of"] != "f1" || evs[0].Data["attempt"] != 2 {
		t.Errorf("requeue events: %s %v", types, evs)
	}
	if _, err := e.svc.Cancel(context.Background(), again.ID); err != nil {
		t.Fatal(err)
	}
	evs, types = log.of(again.ID)
	if types != "job.submitted job.finished" || evs[1].Data["state"] != "cancelled" || evs[1].Data["error"] != domain.CodeCancelled {
		t.Errorf("cancel events: %s %v", types, evs)
	}
}

// A build sends artifacts_ready, with each artifact's name, size, digest and download link,
// after its steps and before finished.
func TestBuildSendsArtifactsReady(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	log := &eventLog{}
	be.events = log
	be.cfg.PublicURL = "https://nexus.example"
	be.build()
	be.submit(be.buildDoc("b1", be.commits[1], `"package":"server"`))
	be.run(be.is("b1", domain.JobDone), nil)
	evs, types := log.of("b1")
	if !strings.HasSuffix(types, "job.artifacts_ready job.finished") || !strings.HasPrefix(types, "job.submitted job.started") {
		t.Fatalf("types: %s", types)
	}
	ready := evs[len(evs)-2].Data
	arts, _ := ready["artifacts"].([]map[string]any)
	if len(arts) != 1 || arts[0]["name"] != "target/release/server" || arts[0]["bytes"] != int64(16) || len(arts[0]["sha256"].(string)) != 64 ||
		arts[0]["url"] != "https://nexus.example/v1/jobs/b1/artifacts/content?name=target%2Frelease%2Fserver" || ready["state"] != "collecting" {
		t.Errorf("artifacts_ready: %v", ready)
	}
}
