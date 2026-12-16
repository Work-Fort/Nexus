// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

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

// flakySink is an event log that refuses the event types in fail (each time, while failing
// is set): the queue is down.
type flakySink struct {
	eventLog
	failMu  sync.Mutex
	fail    map[string]bool
	refused int
}

func (f *flakySink) Emit(ctx context.Context, ev domain.JobEvent) error {
	f.failMu.Lock()
	if f.fail[ev.Type] {
		f.refused++
		f.failMu.Unlock()
		return errors.New("queue down")
	}
	f.failMu.Unlock()
	return f.eventLog.Emit(ctx, ev)
}

func (f *flakySink) heal() {
	f.failMu.Lock()
	defer f.failMu.Unlock()
	f.fail = nil
}

func (l *eventLog) has(job, types string) func() bool {
	return func() bool { _, got := l.of(job); return got == types }
}

// A crash between saving a job's state and queueing its event: the job's start and end are
// saved, the daemon stops before any event is queued, and the next daemon queues
// job.started and job.finished (in that order, with the job's end) when it starts. Once.
func TestLifecycleEventsLostToACrashAreSentOnRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	log := &eventLog{}
	e.events = log
	e.build()
	e.submit(`{"id":"c1","owner":"tester","lane":"background","labels":{"flow/item":"wi_3"},"steps":[{"tool":"fetch","args":["exp1","--ignore-server"]}]}`)

	// what the runner saves, without the events (the daemon stops right after each write)
	ctx := context.Background()
	if err := e.store.SetJobState(ctx, "c1", domain.JobRunning); err != nil {
		t.Fatal(err)
	}
	j := e.job("c1")
	now := time.Now().UTC()
	j.StartedAt, j.FinishedAt, j.Error, j.Run.ErrorDetail = &now, &now, domain.CodeStepFailed, "step 0 exited 3"
	if err := e.store.UpdateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetJobState(ctx, "c1", domain.JobFailed); err != nil {
		t.Fatal(err)
	}
	if _, types := log.of("c1"); types != "job.submitted" {
		t.Fatalf("before the restart: %s", types)
	}

	e.build() // the restart
	e.run(log.has("c1", "job.submitted job.started job.finished"), nil)
	evs, _ := log.of("c1")
	if evs[1].Data["state"] != "running" || evs[1].Labels["flow/item"] != "wi_3" {
		t.Errorf("started: %v", evs[1].Data)
	}
	if fin := evs[2].Data; fin["state"] != "failed" || fin["error"] != domain.CodeStepFailed || fin["error_detail"] != "step 0 exited 3" {
		t.Errorf("finished: %v", fin)
	}

	e.build() // another restart sends nothing again
	e.run(func() bool { return true }, nil)
	if _, types := log.of("c1"); types != "job.submitted job.started job.finished" {
		t.Errorf("after a second restart: %s", types)
	}
}

// The queue refuses job.finished when a job ends: the job still ends, and the next daemon
// queues the event when it starts.
func TestFinishedEventRefusedByTheQueueIsSentOnRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sink := &flakySink{fail: map[string]bool{domain.EventJobFinished: true}}
	e.events = sink
	e.build()
	e.submit(`{"id":"r1","owner":"tester","lane":"background","steps":[{"tool":"fetch","args":["exp1","--ignore-server"]}]}`)
	e.run(e.is("r1", domain.JobDone), nil)
	if _, types := sink.of("r1"); types != "job.submitted job.started job.step_finished" || sink.refused == 0 {
		t.Fatalf("before the restart: %s (refused %d)", types, sink.refused)
	}
	sink.heal()
	e.build()
	e.run(sink.has("r1", "job.submitted job.started job.step_finished job.finished"), nil)
	evs, _ := sink.of("r1")
	if evs[3].Data["state"] != "done" {
		t.Errorf("finished: %v", evs[3].Data)
	}
}

// Without a restart: an event the queue refused is tried again in the background until the
// queue takes it.
func TestRefusedLifecycleEventIsRetriedWhileTheDaemonRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sink := &flakySink{fail: map[string]bool{domain.EventJobStarted: true, domain.EventJobFinished: true}}
	e.events = sink
	e.cfg.EventRetry = 20 * time.Millisecond
	e.build()
	e.submit(`{"id":"t1","owner":"tester","lane":"background","steps":[{"tool":"fetch","args":["exp1","--ignore-server"]}]}`)
	healed := false
	e.run(func() bool {
		if !healed && e.job("t1").State == domain.JobDone {
			sink.heal()
			healed = true
		}
		_, types := sink.of("t1")
		return healed && strings.Contains(types, "job.finished")
	}, nil)
	if _, types := sink.of("t1"); types != "job.submitted job.step_finished job.started job.finished" {
		// started comes late (it was refused), but before finished
		t.Errorf("types: %s", types)
	}
}
