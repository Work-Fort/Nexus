package e2e

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The failure modes of a job on two machines (README, "A job on two machines"): a daemon that
// restarts, a peripheral that is gone for longer than the lease's time-to-live, a cancel.

var leaseIDRE = regexp.MustCompile(`\.w[0-9]*$`)

// leaseJobs lists the peripheral's jobs that are leases (their id ends in ".w", ".w2", ...).
func (p *workerPair) leaseJobs(t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, j := range p.periph.listJobs(t) {
		if m, _ := j.(map[string]any); m != nil {
			if id, _ := m["id"].(string); leaseIDRE.MatchString(id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// The peripheral's daemon restarts while the head's job runs, and is back within the
// time-to-live: it takes over its lease job, the worker goes on (or is started again), the
// head's heartbeats find it again and the head's job is not failed.
func TestTwoMachinePeripheralRestarts(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm6", "30", "0.5")
	p.waitWorker("tm6", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm6", "running")
	p.periph.Stop()
	p.periph.Start()
	j := p.head.WaitJob("tm6", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
	w := p.waitWorker("tm6", "released", func(w map[string]any) bool { return w["state"] == "released" && w["final"] != nil })
	if got := workerOf(w)["lease"]; got != "tm6.w" {
		t.Errorf("the lease: %v", got)
	}
	if ids := p.leaseJobs(t); len(ids) != 1 {
		t.Errorf("leases on the peripheral: %v (one expected)", ids)
	}
	lease := p.periph.WaitJob("tm6.w", "done", "failed", "cancelled")
	if lease["state"] != "done" {
		t.Errorf("the lease should end by the head's release: %v %v", lease["state"], lease["error"])
	}
	p.assertPeripheralBack(t)
}

// The head's daemon dies while its job runs and starts again within the time-to-live: it takes
// over its own job and goes on heartbeating the lease it holds, with no second lease.
func TestTwoMachineHeadRestarts(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm7", "40", "0.5")
	p.waitWorker("tm7", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm7", "running")
	// The kill must find the step running with its status file written: that is what a new
	// daemon takes over. A job that is only "running" may not have started its step yet.
	p.waitHeadJob(t, "tm7", "its step is running with a status file", 90*time.Second, func(j map[string]any) bool {
		steps, _ := runOf(j)["steps"].([]any)
		for _, s := range steps {
			if m, _ := s.(map[string]any); m != nil && m["outcome"] == "running" && m["status_file"] != nil && m["pid"] != nil {
				return true
			}
		}
		return false
	})
	p.head.Kill()
	p.head.Start()
	// The job needs about 20 s of its own; the bound is far above that so a loaded machine
	// does not fail the test, and it says what the job was doing when the time ran out.
	j := p.waitHeadJob(t, "tm7", "the head job to end", 120*time.Second, func(j map[string]any) bool {
		return j["state"] == "done" || j["state"] == "failed" || j["state"] == "cancelled"
	})
	if j["state"] != "done" {
		t.Fatalf("the head job did not end done: %v %v\n%s", j["state"], j["error"], p.observed("tm7"))
	}
	p.waitWorker("tm7", "released", func(w map[string]any) bool { return w["state"] == "released" && w["final"] != nil })
	// the lease is read after its release is recorded: only the one lease may be there
	if ids := p.leaseJobs(t); len(ids) != 1 || ids[0] != "tm7.w" {
		t.Errorf("leases on the peripheral: %v (only tm7.w expected)\n%s", ids, p.observed("tm7"))
	}
	lease := p.waitPeriphJob(t, "tm7.w", 60*time.Second)
	if lease["state"] != "done" {
		t.Errorf("the lease should end by the head's release: %v %v\n%s", lease["state"], lease["error"], p.observed("tm7"))
	}
	p.assertPeripheralBack(t)
}

// waitHeadJob polls the head's job until ok holds; at the limit it fails with the job as last seen.
func (p *workerPair) waitHeadJob(t *testing.T, id, what string, limit time.Duration, ok func(j map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		_, j := p.head.API("GET", "/v1/jobs/"+id, "")
		if ok(j) {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s: waited %s for %s\n%s", id, limit, what, p.observed(id))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitPeriphJob polls the peripheral's lease job until it ends.
func (p *workerPair) waitPeriphJob(t *testing.T, id string, limit time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		_, j := p.periph.API("GET", "/v1/jobs/"+id, "")
		switch j["state"] {
		case "done", "failed", "cancelled":
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("lease job %s: waited %s for it to end\n%s", id, limit, p.observed(strings.TrimSuffix(id, ".w")))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// observed describes both machines for a failure message: the head job's state and worker
// record, the peripheral's lease job, and the tail of both daemons' logs.
func (p *workerPair) observed(id string) string {
	_, hj := p.head.API("GET", "/v1/jobs/"+id, "")
	w := workerOf(hj)
	_, lj := p.periph.API("GET", "/v1/jobs/"+id+".w", "")
	return fmt.Sprintf("head job %s: state=%v error=%v\nworker: lease=%v state=%v renewed_at=%v final=%v\nperipheral lease job: state=%v error=%v\nhead log (last 30 lines):\n%s\nperipheral log (last 30 lines):\n%s",
		id, hj["state"], hj["error"], w["lease"], w["state"], w["renewed_at"], w["final"], lj["state"], lj["error"], lastLines(p.head.Log(), 30), lastLines(p.periph.Log(), 30))
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// The peripheral reboots: its daemon and its worker are gone for longer than the time-to-live.
// The head's job fails with worker_unavailable, its engine stopped; a requeue makes a new job
// with a new lease of its own (there is no automatic retry), and cancelling that job releases
// the lease at once, not after the time-to-live.
func TestTwoMachinePeripheralGoneThenRequeueAndCancel(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm8", "60", "0.5")
	p.waitWorker("tm8", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm8", "running")
	p.periph.Kill()
	p.periph.killMock()
	j := p.head.WaitJob("tm8", "failed", "done", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_unavailable" {
		t.Fatalf("head job: %v %v\n%s", j["state"], j["error"], p.head.Log())
	}
	if detail, _ := runOf(j)["error_detail"].(string); !strings.Contains(detail, "periph") && !strings.Contains(detail, "peer") {
		t.Errorf("the error says nothing of the peer: %q", detail)
	}
	if got := strings.TrimSpace(p.head.Machine("engine.active")); got != "" {
		t.Errorf("the head's engine is still active: %q", got)
	}
	// the peripheral comes back: its old lease job is taken over, finds no heartbeat, and ends
	p.periph.Start()
	lease := p.periph.WaitJob("tm8.w", "failed", "done", "cancelled")
	if lease["state"] == "running" {
		t.Fatalf("the lease goes on")
	}
	p.assertPeripheralBack(t)
	// a requeue is a new job with a new lease
	code, body := p.head.API("POST", "/v1/jobs/tm8/requeue", "")
	if code != 201 && code != 200 {
		t.Fatalf("requeue: %d %v", code, body)
	}
	id, _ := body["id"].(string)
	if id == "" || id == "tm8" {
		t.Fatalf("requeued id: %v", body)
	}
	w := workerOf(p.waitWorker(id, "granted", func(w map[string]any) bool { return w["state"] == "granted" }))
	if w["lease"] != id+".w" {
		t.Errorf("the requeued job's lease: %v", w["lease"])
	}
	p.head.WaitJob(id, "running")
	// cancel releases the lease promptly: the lease job is done (a release), not lease_expired
	began := time.Now()
	if code, body := p.head.API("POST", "/v1/jobs/"+id+"/cancel", ""); code != 200 && code != 202 {
		t.Fatalf("cancel: %d %v", code, body)
	}
	p.head.WaitJob(id, "cancelled", "failed", "done")
	lease = p.periph.WaitJob(id+".w", "done", "failed", "cancelled")
	if lease["state"] != "done" || time.Since(began) > 8*time.Second {
		t.Errorf("the lease after a cancel: %v %v after %s", lease["state"], lease["error"], time.Since(began))
	}
	p.assertPeripheralBack(t)
}

// submitProgress submits a head job whose tool reports its progress, so that a graceful pause
// can stop it at a unit.
func (p *workerPair) submitProgress(id, spans, sleep string) {
	p.head.t.Helper()
	if code, body := p.head.API("POST", "/v1/jobs", jobDoc(id, twoMachineJob, 5, "--spans", spans, "--sleep", sleep, "--progress", "yes")); code != 201 {
		p.head.t.Fatalf("submit %s: %d %v", id, code, body)
	}
}

// A pause that holds the server keeps the lease and the worker: the head goes on renewing the
// lease through the pause (longer than the time-to-live), and the resume goes on with the same lease.
func TestTwoMachinePauseHoldKeepsTheLease(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submitProgress("tm9", "80", "0.2")
	p.waitWorker("tm9", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm9", "running")
	if code, body := p.head.API("POST", "/v1/jobs/tm9/pause", ""); code != 200 {
		t.Fatalf("pause: %d %v", code, body)
	}
	p.head.WaitJob("tm9", "paused")
	time.Sleep(14 * time.Second) // longer than the lease's time-to-live
	lease := p.periph.WaitJob("tm9.w", "running")
	if lease["state"] != "running" {
		t.Fatalf("the lease while the job is paused holding: %v %v\nperiph:\n%s", lease["state"], lease["error"], p.periph.Log())
	}
	if w := workerOf(p.head.WaitJob("tm9", "paused")); w["state"] != "granted" {
		t.Errorf("the worker record of a job paused holding: %v", w)
	}
	if code, body := p.head.API("POST", "/v1/jobs/tm9/resume", ""); code != 200 {
		t.Fatalf("resume: %d %v", code, body)
	}
	j := p.head.WaitJob("tm9", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
	if ids := p.leaseJobs(t); len(ids) != 1 {
		t.Errorf("leases: %v (one expected)", ids)
	}
	p.assertPeripheralBack(t)
}

// A pause that yields the server releases the lease: the peripheral's worker stops and its lane
// is free; the resume asks for a new lease (an id of its own, one more transition) before the
// head's engine starts again. Both a graceful and a now pause are tried; the job ends done.
func TestTwoMachinePauseYieldReleasesTheLease(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submitProgress("tm10", "60", "0.2")
	p.waitWorker("tm10", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm10", "running")
	for n, query := range []string{"server=yield", "now=true&server=yield"} {
		lease := "tm10.w"
		if n > 0 {
			lease = "tm10.w" + string(rune('2'+n-1))
		}
		if code, body := p.head.API("POST", "/v1/jobs/tm10/pause?"+query, ""); code != 200 {
			t.Fatalf("pause %s: %d %v", query, code, body)
		}
		p.head.WaitJob("tm10", "paused")
		ended := p.periph.WaitJob(lease, "done", "failed", "cancelled")
		if ended["state"] != "done" {
			t.Fatalf("the lease %s after a yield: %v %v\nperiph:\n%s", lease, ended["state"], ended["error"], p.periph.Log())
		}
		p.assertPeripheralBack(t)
		if w := p.waitWorker("tm10", "released", func(w map[string]any) bool { return w["state"] == "released" && w["final"] != nil }); workerOf(w)["lease"] != lease {
			t.Errorf("the record after a yield: %v", workerOf(w))
		}
		if got := strings.TrimSpace(p.head.Machine("engine.active")); got != "" {
			t.Errorf("the head's engine runs while the job yielded: %q", got)
		}
		if code, body := p.head.API("POST", "/v1/jobs/tm10/resume", ""); code != 200 {
			t.Fatalf("resume: %d %v", code, body)
		}
		next := "tm10.w" + string(rune('2'+n))
		w := p.waitWorker("tm10", "a new lease", func(w map[string]any) bool { return w["lease"] == next && w["state"] == "granted" })
		if workerOf(w)["transitions"] != float64(n+1) {
			t.Errorf("transitions: %v", workerOf(w))
		}
		p.head.WaitJob("tm10", "running")
	}
	if code, body := p.head.API("POST", "/v1/jobs/tm10/cancel", ""); code != 200 && code != 202 {
		t.Fatalf("cancel: %d %v", code, body)
	}
	p.head.WaitJob("tm10", "cancelled", "failed", "done")
	if ids := p.leaseJobs(t); len(ids) != 3 {
		t.Errorf("leases: %v (three expected)", ids)
	}
	p.periph.WaitJob("tm10.w3", "done", "failed", "cancelled")
	p.assertPeripheralBack(t)
}
