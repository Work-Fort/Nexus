package service_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// withStart adds a start_when to a job document.
func withStart(doc, expr string) string {
	return strings.Replace(doc, `"owner"`, `"start_when":"`+expr+`","owner"`, 1)
}

func pendingWait(e *env, id string) *domain.StartWait {
	d, err := e.svc.Get(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return d.Job.StartWait
}

func TestStartWhenFalsePassesTheJobOverUntilTheReadingChanges(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	ctx := context.Background()
	e.svc.RefreshReadings(ctx) // memory is 64 GiB
	e.submit(withStart(e.doc("late", ram16, 0, "fake"), "machine.memory_available_gib > 100.0"))
	e.add("now", ram16, 0)
	e.run(func() bool { return e.job("now").State == domain.JobDone && pendingWait(e, "late") != nil }, nil)
	eq(t, "late is still pending", e.job("late").State, domain.JobPending)
	if w := pendingWait(e, "late"); w.Error != "" {
		t.Errorf("a false expression is not an error: %+v", w)
	}
	d, _ := e.svc.Get(ctx, "late")
	sum := e.svc.SummarizeJob(ctx, d.Job)
	eq(t, "summary start_when", sum.StartWhen, "machine.memory_available_gib > 100.0")
	if sum.StartWait == nil {
		t.Error("the summary does not say the job waits")
	}
	// the reading changes (a manual refresh, no waiting): the next look at the queue starts it
	e.write("mem_available_gib", "200")
	e.svc.RefreshReadings(ctx)
	e.runAll()
	eq(t, "late runs", e.job("late").State, domain.JobDone)
	if pendingWait(e, "late") != nil {
		t.Error("a job that ran still shows a wait")
	}
}

func TestStartWhenErrorIsAWaitingReasonNotACrash(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	ctx := context.Background()
	// no reading of the memory has been made: the expression cannot be evaluated
	e.submit(withStart(e.doc("w1", ram16, 0, "fake"), "machine.memory_available_gib > 1.0"))
	e.run(func() bool { w := pendingWait(e, "w1"); return w != nil && w.Error != "" }, nil)
	eq(t, "still pending", e.job("w1").State, domain.JobPending)
	eq(t, "the queue is not halted", e.halted(), "")
	e.svc.RefreshReadings(ctx)
	e.runAll()
	eq(t, "runs once readable", e.job("w1").State, domain.JobDone)
}

// peerStub is a peer line whose peer answers or not.
type peerStub struct {
	domain.WorkerPeers
	up atomic.Bool
}

func (p *peerStub) Labels(context.Context, string) (map[string]string, error) {
	if p.up.Load() {
		return map[string]string{"role": "periph"}, nil
	}
	return nil, domain.ErrPeerUnreachable
}

func TestStartWhenSeesPeersFromTheKeptReading(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	ctx := context.Background()
	p := &peerStub{}
	e.peers = p
	e.cfg.Workers = service.WorkerConfig{PeerNames: []string{"periph"}, PeerLabels: map[string]map[string]string{"periph": {"site": "lab"}}}
	e.build()
	e.svc.RefreshReadings(ctx)
	e.submit(withStart(e.doc("p1", ram16, 0, "fake"), "peers['periph'].up && peers['periph'].labels['role'] == 'periph' && peers['periph'].labels['site'] == 'lab'"))
	e.run(func() bool { return pendingWait(e, "p1") != nil }, nil)
	eq(t, "waits while the peer is down", e.job("p1").State, domain.JobPending)
	p.up.Store(true)
	e.svc.RefreshReadings(ctx)
	e.runAll()
	eq(t, "runs when the peer is up", e.job("p1").State, domain.JobDone)
}

func TestStartWhenIsTypeCheckedAtSubmit(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	for _, expr := range []string{"machine.queue ==", "result.spans == 1"} {
		_, err := e.svc.Submit(context.Background(), []byte(withStart(e.doc("s1", ram16, 0, "fake"), expr)))
		if err == nil || !strings.Contains(err.Error(), "start_when") {
			t.Errorf("%q: %v", expr, err)
		}
	}
}
