package e2e

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two machines that each have both roles: each is a head (its engine has a worker part on the
// other machine) and a peripheral (it takes the other's leases). Each daemon has the worker
// engine, accept_workers_from, peers.list and a head engine.
type mutualPair struct{ a, b *Daemon }

func newMutualPair(t *testing.T) *mutualPair {
	t.Helper()
	a, b := NewDaemonDir(t), NewDaemonDir(t)
	a.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=box-a")
	b.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=box-b")
	for _, d := range []*Daemon{a, b} {
		id := strings.Repeat("7c", 32)
		must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(rpcImage+":t1 "+id+"\n"+rpcImage+":w1 "+id+"\n"), 0o600))
	}
	portA, portB := strings.TrimSpace(a.Machine("port")), strings.TrimSpace(b.Machine("port"))
	cfg := func(self *Daemon, selfPort, peer, peerAddr, peerPort string) {
		self.AppendConfig(`  rpc_worker:
    role: worker
    unit: nexus-rpc-worker
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    container_port: ` + selfPort + `
    publish: ["127.0.0.1:` + selfPort + `:` + selfPort + `"]
    command: [rpc-server, --host, 0.0.0.0, --port, "{port}"]
    health_timeout_min: 1
    allowed_flags: ["--threads"]
  llama_rpc:
    unit: nexus-llama-rpc
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    health_timeout_min: 1
    allowed_flags: ["--model", "--ctx-size"]
    model_flags: ["--model"]
    worker: {peer: ` + peer + `, engine: rpc-worker, port: ` + peerPort + `}
peers:
  accept_workers_from: [127.0.0.1]
  list:
    - {name: ` + peer + `, url: "http://` + peerAddr + `", link: 127.0.0.1}
  lease: {ttl_s: 10, heartbeat_s: 2, link_timeout_s: 3, retry_window_min: 1, grant_wait_min: 1}
`)
	}
	cfg(a, portA, "box-b", b.addr, portB)
	cfg(b, portB, "box-a", a.addr, portA)
	a.Start()
	b.Start()
	return &mutualPair{a: a, b: b}
}

func (m *mutualPair) submitBoth(t *testing.T, idA, idB string) {
	t.Helper()
	var wg sync.WaitGroup
	for _, s := range []struct {
		d  *Daemon
		id string
	}{{m.a, idA}, {m.b, idB}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, body := s.d.API("POST", "/v1/jobs", jobDoc(s.id, twoMachineJob, 5, "--spans", "3", "--sleep", "0.3")); code != 201 {
				t.Errorf("submit %s: %d %v", s.id, code, body)
			}
		}()
	}
	wg.Wait()
}

// Both machines queue a two-machine job at the same moment. Each lane must not end up held by
// the other's lease while its own job waits for it: both jobs complete, one after the other,
// and neither fails.
func TestMutualWorkersDoNotDeadlock(t *testing.T) {
	m := newMutualPair(t)
	m.submitBoth(t, "ma1", "mb1")
	// the machine that goes second says why it waits: box-a, whose name sorts first, does not take
	// box-b's lease while its own job is in line
	deadline, seen := time.Now().Add(30*time.Second), ""
	for time.Now().Before(deadline) && !strings.Contains(seen, "its own two-machine job") {
		_, j := m.b.API("GET", "/v1/jobs/mb1", "")
		if w := workerOf(j); w != nil {
			seen, _ = w["position"].(string)
		}
		if j["state"] == "done" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(seen, "its own two-machine job") {
		t.Errorf("the waiting job of box-b never said why it waits: %q", seen)
	}
	ja := m.a.WaitJob("ma1", "done", "failed", "cancelled")
	jb := m.b.WaitJob("mb1", "done", "failed", "cancelled")
	for _, c := range []struct {
		name string
		j    map[string]any
		d    *Daemon
	}{{"ma1", ja, m.a}, {"mb1", jb, m.b}} {
		if c.j["state"] != "done" {
			t.Fatalf("%s: %v %v\na:\n%s\nb:\n%s", c.name, c.j["state"], c.j["error"], m.a.Log(), m.b.Log())
		}
	}
	// one after the other: each job holds both lanes while it runs
	sa, fa := ja["started_at"].(string), ja["finished_at"].(string)
	sb, fb := jb["started_at"].(string), jb["finished_at"].(string)
	if !(fa <= sb || fb <= sa) {
		t.Errorf("the two jobs overlap: ma1 %s to %s, mb1 %s to %s", sa, fa, sb, fb)
	}
}

// A queue of two jobs on each machine, submitted together, completes with no failure.
func TestMutualWorkersQueues(t *testing.T) {
	m := newMutualPair(t)
	for n := 1; n <= 2; n++ {
		m.submitBoth(t, "ma"+strconv.Itoa(n), "mb"+strconv.Itoa(n))
	}
	for _, c := range []struct {
		d  *Daemon
		id string
	}{{m.a, "ma1"}, {m.b, "mb1"}, {m.a, "ma2"}, {m.b, "mb2"}} {
		if j := c.d.WaitJob(c.id, "done", "failed", "cancelled"); j["state"] != "done" {
			t.Fatalf("%s: %v %v\na:\n%s\nb:\n%s", c.id, j["state"], j["error"], m.a.Log(), m.b.Log())
		}
	}
}

// A daemon that lists itself as its own peer never takes a worker from itself: the lease would
// hold the lane the job needs. The job fails at once with worker_refused.
func TestMutualWorkerNeverFromItself(t *testing.T) {
	d := NewDaemonDir(t)
	d.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=box-a")
	id := strings.Repeat("7c", 32)
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(rpcImage+":t1 "+id+"\n"+rpcImage+":w1 "+id+"\n"), 0o600))
	port := strings.TrimSpace(d.Machine("port"))
	d.AppendConfig(`  rpc_worker:
    role: worker
    unit: nexus-rpc-worker
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    container_port: ` + port + `
    publish: ["127.0.0.1:` + port + `:` + port + `"]
    command: [rpc-server, --host, 0.0.0.0, --port, "{port}"]
    health_timeout_min: 1
    allowed_flags: ["--threads"]
  llama_rpc:
    unit: nexus-llama-rpc
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    health_timeout_min: 1
    allowed_flags: ["--model", "--ctx-size"]
    model_flags: ["--model"]
    worker: {peer: box-a, engine: rpc-worker, port: ` + port + `}
peers:
  accept_workers_from: [127.0.0.1]
  list:
    - {name: box-a, url: "http://` + d.addr + `", link: 127.0.0.1}
  lease: {ttl_s: 10, heartbeat_s: 2, link_timeout_s: 3, retry_window_min: 1}
`)
	d.Start()
	if code, body := d.API("POST", "/v1/jobs", jobDoc("self1", twoMachineJob, 5, "--spans", "2", "--sleep", "0.2")); code != 201 {
		t.Fatalf("submit: %d %v", code, body)
	}
	j := d.WaitJob("self1", "done", "failed", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_refused" {
		t.Errorf("a job whose worker is on its own machine: %v %v", j["state"], j["error"])
	}
}

func (m *mutualPair) submit(t *testing.T, d *Daemon, id string) {
	t.Helper()
	if code, body := d.API("POST", "/v1/jobs", jobDoc(id, twoMachineJob, 5, "--spans", "3", "--sleep", "0.3")); code != 201 {
		t.Fatalf("submit %s: %d %v", id, code, body)
	}
}

func (m *mutualPair) waitBoth(t *testing.T, idA, idB string) {
	t.Helper()
	for _, c := range []struct {
		d  *Daemon
		id string
	}{{m.a, idA}, {m.b, idB}} {
		if j := c.d.WaitJob(c.id, "done", "failed", "cancelled"); j["state"] != "done" {
			t.Fatalf("%s: %v %v\na:\n%s\nb:\n%s", c.id, j["state"], j["error"], m.a.Log(), m.b.Log())
		}
	}
}

// The two submits at other offsets, either machine first: the point where the leases are asked
// for falls before, between and after each other's grant.
func TestMutualWorkersStaggered(t *testing.T) {
	for _, gap := range []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, 2500 * time.Millisecond, 4 * time.Second} {
		for _, aFirst := range []bool{true, false} {
			t.Run(gap.String()+map[bool]string{true: "-a-first", false: "-b-first"}[aFirst], func(t *testing.T) {
				m := newMutualPair(t)
				first, second := m.a, m.b
				idFirst, idSecond := "ma1", "mb1"
				if !aFirst {
					first, second, idFirst, idSecond = m.b, m.a, "mb1", "ma1"
				}
				m.submit(t, first, idFirst)
				time.Sleep(gap)
				m.submit(t, second, idSecond)
				m.waitBoth(t, "ma1", "mb1")
			})
		}
	}
}

// A head that restarts while both jobs wait goes on with its own job and the lease it holds.
func TestMutualWorkersHeadRestartWhileWaiting(t *testing.T) {
	m := newMutualPair(t)
	m.submitBoth(t, "ma1", "mb1")
	time.Sleep(1 * time.Second)
	m.a.Kill()
	m.a.Start()
	m.waitBoth(t, "ma1", "mb1")
}

// box-a, whose name sorts first, has a stream of two-machine jobs. A job that box-b submits while
// the first of them runs is taken before the stream is over: its lease arrived after the first
// job asked for its worker and before the second one did, so it waits for the current job only.
func TestMutualWorkersStreamDoesNotStarveTheOther(t *testing.T) {
	m := newMutualPair(t)
	for _, id := range []string{"ma1", "ma2", "ma3", "ma4"} {
		m.submit(t, m.a, id)
	}
	m.a.WaitJob("ma1", "running")
	m.submit(t, m.b, "mb1")
	m.waitBoth(t, "ma4", "mb1")
	jb := m.b.WaitJob("mb1", "done")
	for _, id := range []string{"ma2", "ma3", "ma4"} {
		ja := m.a.WaitJob(id, "done")
		t.Logf("%s ran %v to %v; mb1 ran %v to %v", id, ja["started_at"], ja["finished_at"], jb["started_at"], jb["finished_at"])
	}
	a3 := m.a.WaitJob("ma3", "done")
	if jb["finished_at"].(string) > a3["started_at"].(string) {
		t.Errorf("mb1 waited for the whole stream: it finished %v, ma3 started %v", jb["finished_at"], a3["started_at"])
	}
}
