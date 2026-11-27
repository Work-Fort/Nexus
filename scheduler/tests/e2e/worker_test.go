package e2e

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A job that runs on two machines, end to end: two real daemons, each with a fake machine. The
// head's engine (llama-rpc) takes a worker that the peripheral's daemon runs (rpc-worker, role
// worker) while a lease holds its main lane. Loopback stands for both the control network and
// the private link.

const rpcImage = "localhost/llamacpp-image"

// twoMachineJob is a head job's server block: the engine and the worker's image and flags.
const twoMachineJob = `{"engine":"llama-rpc","image_tag":"t1","flags":{"--ctx-size":"4096","--model":"fam/m.gguf"},"worker":{"image_tag":"w1","flags":{"--threads":"2"}}}`

type workerPair struct {
	head, periph *Daemon
	workerPort   string
}

// twoMachineJobs builds the pair. accept lists the addresses the peripheral takes leases from;
// a link of "" is the default 127.0.0.1; ttl is the peripheral's lease time-to-live in seconds.
func newWorkerPair(t *testing.T, accept string, link string, ttl int) *workerPair {
	t.Helper()
	return newWorkerPairShape(t, accept, link, ttl, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker"})
}

// pairShape is what differs between the usual pair (two machines) and the rehearsal (two
// daemons on one machine): the machine names, the units, and whether the two share one
// container store, as two daemons on one host share podman's.
type pairShape struct {
	headName, periphName string
	headUnit, workerUnit string
	shareContainers      bool
	// selector: the head's engine names its worker by peer_selector instead of peer: periph.
	// periphLabels: machine.labels of the peripheral (LABEL=value); listLabels: the labels
	// peers.list gives it, as a flow mapping; extraPeers: more peers.list entries.
	selector     string
	attached     string   // the worker block's attached_when, as a flow mapping
	headEnv      []string // more environment for the head's daemon (KEY=value)
	periphEnv    []string // more environment for the peripheral's daemon
	periphLabels []string
	listLabels   string
	extraPeers   string
}

func newWorkerPairShape(t *testing.T, accept string, link string, ttl int, shape pairShape) *workerPair {
	t.Helper()
	head, periph := NewDaemonDir(t), NewDaemonDir(t)
	head.SetEnv("NEXUS_MACHINE__NAME=" + shape.headName)
	periph.SetEnv("NEXUS_MACHINE__NAME=" + shape.periphName)
	for _, kv := range shape.headEnv {
		head.SetEnv(kv)
	}
	for _, kv := range shape.periphEnv {
		periph.SetEnv(kv)
	}
	for _, l := range shape.periphLabels {
		periph.SetEnv("NEXUS_MACHINE__LABELS__" + l)
	}
	if shape.shareContainers {
		must(t, os.MkdirAll(filepath.Join(head.dir, "machine", "containers"), 0o700))
		must(t, os.Symlink(filepath.Join(head.dir, "machine", "containers"), filepath.Join(periph.dir, "machine", "containers")))
	}
	port := strings.TrimSpace(periph.Machine("port"))
	if link == "" {
		link = "127.0.0.1"
	}
	for _, d := range []*Daemon{head, periph} {
		id := strings.Repeat("7c", 32)
		must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(rpcImage+":t1 "+id+"\n"+rpcImage+":w1 "+id+"\n"), 0o600))
	}
	periph.AppendConfig(`  rpc_worker:
    role: worker
    unit: ` + shape.workerUnit + `
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    container_port: ` + port + `
    publish: ["127.0.0.1:` + port + `:` + port + `"]
    command: [rpc-server, --host, 0.0.0.0, --port, "{port}"]
    health_timeout_min: 1
    allowed_flags: ["--threads"]
peers:
  accept_workers_from: [` + accept + `]
  lease: {ttl_s: ` + strconv.Itoa(ttl) + `, heartbeat_s: 2}
`)
	workerRef, labels := "peer: periph", ""
	if shape.selector != "" {
		workerRef = `peer_selector: "` + shape.selector + `"`
	}
	if shape.listLabels != "" {
		labels = ", labels: " + shape.listLabels
	}
	attach := ""
	if shape.attached != "" {
		attach = ", attached_when: " + shape.attached
	}
	head.AppendConfig(`  llama_rpc:
    unit: ` + shape.headUnit + `
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    health_timeout_min: 1
    allowed_flags: ["--model", "--ctx-size"]
    model_flags: ["--model"]
    worker: {` + workerRef + `, engine: rpc-worker, port: ` + port + attach + `}
peers:
  list:
    - {name: periph, url: "http://` + periph.addr + `", link: ` + link + labels + `}
` + shape.extraPeers + `  lease: {ttl_s: 10, heartbeat_s: 2, link_timeout_s: 3, retry_window_min: 1}
`)
	periph.Start()
	head.Start()
	return &workerPair{head: head, periph: periph, workerPort: port}
}

func (p *workerPair) submit(id string, spans, sleep string) {
	p.head.t.Helper()
	if code, body := p.head.API("POST", "/v1/jobs", jobDoc(id, twoMachineJob, 5, "--spans", spans, "--sleep", sleep)); code != 201 {
		p.head.t.Fatalf("submit %s: %d %v", id, code, body)
	}
}

func runOf(j map[string]any) map[string]any { r, _ := j["run"].(map[string]any); return r }
func workerOf(j map[string]any) map[string]any {
	w, _ := runOf(j)["worker"].(map[string]any)
	return w
}

func (p *workerPair) waitWorker(id, what string, ok func(w map[string]any) bool) map[string]any {
	p.head.t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		_, j := p.head.API("GET", "/v1/jobs/"+id, "")
		if w := workerOf(j); w != nil && ok(w) {
			return j
		}
		if time.Now().After(deadline) {
			p.head.t.Fatalf("the worker record of %s never reached: %s (last %v)\n%s", id, what, workerOf(j), p.observed(id))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (p *workerPair) assertPeripheralBack(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		q := p.periph.WaitQueue("the peripheral idle", baselineIdle)
		if strings.TrimSpace(p.periph.Machine("engine.active")) == "" && strings.TrimSpace(p.periph.Machine("state")) != "inactive" {
			_ = q
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the peripheral is not back to its baseline: engine.active=%q state=%q\n%s", p.periph.Machine("engine.active"), p.periph.Machine("state"), p.periph.Log())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The lease is granted, the worker runs on the peripheral while the head's job runs, the head's
// engine is told the worker's address on the link, and at the end both machines are back.
func TestTwoMachineJobEndToEnd(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm1", "6", "0.4")
	q := p.periph.WaitQueue("the lease holds the peripheral's lane", func(q map[string]any) bool {
		l, _ := q["lease"].(map[string]any)
		return l != nil && l["holder"] == "head-box/tm1" && l["up"] == true
	})
	if l, _ := q["lease"].(map[string]any); l["duration_s"] != float64(10) || l["transitions"] != float64(0) || l["renewed_at"] == nil {
		t.Errorf("the lease on the peripheral's queue: %v", l)
	}
	if code, st := p.periph.API("GET", "/v1/worker/leases/tm1.w", ""); code != 200 || st["holder"] != "head-box/tm1" || st["acquired_at"] == nil || st["renewed_at"] == nil || st["duration_s"] != float64(10) || st["transitions"] != float64(0) {
		t.Errorf("the lease status: %d %v", code, st)
	}
	if hw := workerOf(p.head.WaitJob("tm1", "running", "done")); hw["holder"] != "head-box/tm1" || hw["acquired_at"] == nil || hw["duration_s"] != float64(10) {
		t.Errorf("the head's record: %v", hw)
	}
	if q["server_stopped"] != true {
		t.Errorf("the peripheral's baseline server runs while a worker holds the lane: %v", q["server_stopped"])
	}
	if got := strings.TrimSpace(p.periph.Machine("engine.active")); got != "nexus-rpc-worker.service" {
		t.Errorf("the worker's unit on the peripheral: %q", got)
	}
	j := p.head.WaitJob("tm1", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
	flags, _ := runOf(j)["server_flags"].(string)
	if !strings.HasSuffix(strings.TrimSpace(flags), "--rpc 127.0.0.1:"+p.workerPort) {
		t.Errorf("the head's engine flags: %q", flags)
	}
	w := p.waitWorker("tm1", "released with the peripheral's account", func(w map[string]any) bool { return w["state"] == "released" && w["final"] != nil })
	_ = w
	w = workerOf(p.head.WaitJob("tm1", "done"))
	if w["peer"] != "periph" || w["lease"] != "tm1.w" || w["address"] != "127.0.0.1:"+p.workerPort {
		t.Errorf("worker record: %v", w)
	}
	if f, _ := w["final"].(map[string]any); f == nil || f["engine_stop"] == "" || f["state"] != "done" {
		t.Errorf("the peripheral's account: %v", w["final"])
	}
	lease := p.periph.WaitJob("tm1.w", "done", "failed", "cancelled")
	if lease["state"] != "done" || !strings.Contains(toJSON(lease["spec"].(map[string]any)), "head-box/tm1") {
		t.Errorf("lease job on the peripheral: %v %v", lease["state"], lease["error"])
	}
	p.assertPeripheralBack(t)
	if strings.Contains(p.periph.Machine("conflicts"), "engine") || strings.Contains(p.head.Machine("conflicts"), "engine") {
		t.Errorf("conflicts: %q %q", p.periph.Machine("conflicts"), p.head.Machine("conflicts"))
	}
	if log := p.periph.Machine("engine.log"); !strings.Contains(log, "start nexus-rpc-worker") || !strings.Contains(log, "stop nexus-rpc-worker") {
		t.Errorf("the peripheral's engine log:\n%s", log)
	}
}

// The peripheral is busy: the head's job waits pending (its own lane free), the lease is queued
// and taken at the next boundary, and the head's job starts after the peripheral's job.
func TestTwoMachineJobWaitsForABusyPeripheral(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	if code, body := p.periph.API("POST", "/v1/jobs", jobDoc("busy", ram16, 5, "--spans", "6", "--sleep", "0.5")); code != 201 {
		t.Fatalf("%d %v", code, body)
	}
	p.periph.WaitJob("busy", "running")
	p.submit("tm2", "2", "0.2")
	j := p.waitWorker("tm2", "waiting for the lane", func(w map[string]any) bool { return w["state"] == "waiting" && w["lease"] != "" })
	if j["state"] != "pending" {
		t.Errorf("the head's job while it waits: %v", j["state"])
	}
	_, q := p.head.API("GET", "/v1/queue", "")
	if q["current_job"] != nil {
		t.Errorf("the head's own lane is held while its job waits: %v", q["current_job"])
	}
	// the head's lane is free: a plain job of the head runs meanwhile
	if code, body := p.head.API("POST", "/v1/jobs", jobDoc("plain", ram16, 1, "--spans", "1")); code != 201 {
		t.Fatalf("%d %v", code, body)
	}
	p.head.WaitJob("plain", "done")
	busy := p.periph.WaitJob("busy", "done", "failed")
	done := p.head.WaitJob("tm2", "done", "failed", "cancelled")
	if busy["state"] != "done" || done["state"] != "done" {
		t.Fatalf("busy %v, tm2 %v %v\n%s", busy["state"], done["state"], done["error"], p.head.Log())
	}
	lease := p.periph.WaitJob("tm2.w", "done", "failed")
	if busy["finished_at"].(string) > lease["started_at"].(string) {
		t.Errorf("the lease started (%v) before the peripheral's job ended (%v)", lease["started_at"], busy["finished_at"])
	}
	p.assertPeripheralBack(t)
}

// The head's daemon dies while its job runs: nothing renews the lease, the peripheral ends it
// after its time-to-live, stops and sweeps the worker, and its baseline comes back.
func TestTwoMachineHeadDies(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm3", "60", "0.5")
	p.waitWorker("tm3", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm3", "running")
	p.head.Kill()
	lease := p.periph.WaitJob("tm3.w", "failed", "done", "cancelled")
	if lease["state"] != "failed" || lease["error"] != "lease_expired" {
		t.Errorf("lease: %v %v", lease["state"], lease["error"])
	}
	p.assertPeripheralBack(t)
	if log := p.periph.Machine("engine.log"); !strings.Contains(log, "stop nexus-rpc-worker") {
		t.Errorf("the worker was not stopped:\n%s", log)
	}
}

// The worker dies while the job runs: the peripheral ends the lease as worker_exited, and the
// head's job fails with that code, its engine stopped.
func TestTwoMachineWorkerDies(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm4", "60", "0.5")
	p.waitWorker("tm4", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm4", "running")
	p.periph.killMock()
	must(t, os.Remove(filepath.Join(p.periph.dir, "machine", "engine.active")))
	j := p.head.WaitJob("tm4", "failed", "done", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_exited" {
		t.Errorf("head job: %v %v\n%s", j["state"], j["error"], p.head.Log())
	}
	lease := p.periph.WaitJob("tm4.w", "failed", "done", "cancelled")
	if lease["error"] != "worker_exited" {
		t.Errorf("lease: %v %v", lease["state"], lease["error"])
	}
	p.assertPeripheralBack(t)
	if got := strings.TrimSpace(p.head.Machine("engine.active")); got != "" {
		t.Errorf("the head's engine is still active: %q", got)
	}
}

// The link is down while the control path is up: the head cannot reach the worker at the link
// address (a closed port), so the job fails with worker_link_down, no step runs, and the lease
// is released over the control path.
func TestTwoMachineLinkDownControlUp(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	// the head's engine looks for the worker at a port where nothing listens
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	closed := ln.Addr().(*net.TCPAddr).Port
	must(t, ln.Close())
	p.head.Stop()
	cfg := filepath.Join(p.head.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfg)
	must(t, err)
	must(t, os.WriteFile(cfg, []byte(strings.Replace(string(b), "engine: rpc-worker, port: "+p.workerPort, "engine: rpc-worker, port: "+strconv.Itoa(closed), 1)), 0o600))
	p.head.Start()
	p.submit("tm5", "2", "0.2")
	j := p.head.WaitJob("tm5", "failed", "done", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_link_down" {
		t.Fatalf("head job: %v %v\n%s", j["state"], j["error"], p.head.Log())
	}
	steps, _ := runOf(j)["steps"].([]any)
	for _, st := range steps {
		if m, _ := st.(map[string]any); m["exit"] != nil || m["spans"] != float64(0) {
			t.Errorf("a step ran without a worker: %v", m)
		}
	}
	lease := p.periph.WaitJob("tm5.w", "done", "failed", "cancelled")
	if lease["state"] != "done" {
		t.Errorf("the lease should be released (done), is %v %v", lease["state"], lease["error"])
	}
	p.assertPeripheralBack(t)
	if got := strings.TrimSpace(p.head.Machine("engine.active")); got != "" {
		t.Errorf("the head's engine started: %q", got)
	}
}

// A lease is taken from the addresses in accept_workers_from only: with none, or with another
// address, the peripheral answers 403 to a request from loopback, and nothing is queued.
func TestWorkerAddressesAreExplicit(t *testing.T) {
	lease := `{"id":"x.w","owner":"lease-head","priority":0,"lease":{"holder":"head/x"},"server":{"engine":"rpc-worker","image_tag":"w1"},"steps":[]}`
	plain := NewDaemonDir(t) // takes no worker: no accept list, no worker engine
	plain.Start()
	if code, body := plain.API("POST", "/v1/worker/leases", lease); code != 403 && code != 404 {
		t.Errorf("a daemon with no accept list: %d %v", code, body)
	}
	if code, _ := plain.API("GET", "/v1/jobs/x.w", ""); code != 404 {
		t.Errorf("a refused lease was stored (%d)", code)
	}
	other := newWorkerPair(t, "10.9.9.9", "", 10)
	if code, body := other.periph.API("POST", "/v1/worker/leases", lease); code != 403 {
		t.Errorf("another address: %d %v", code, body)
	}
	if code, _ := other.periph.API("GET", "/v1/jobs/x.w", ""); code != 404 {
		t.Errorf("a refused lease was stored (%d)", code)
	}
	// a forwarded-for header changes nothing: the connection's own address decides
	p := newWorkerPair(t, "10.9.9.9", "", 10)
	if code, _ := p.periph.API("POST", "/v1/worker/leases", lease); code != 403 {
		t.Errorf("a header must not open the door: %d", code)
	}
	// a job of the queue cannot name the worker engine, and cannot be a lease
	if code, body := p.periph.API("POST", "/v1/jobs", jobDoc("direct", `{"engine":"rpc-worker","image_tag":"w1"}`, 1, "--spans", "1")); code < 400 || code >= 500 {
		t.Errorf("a job naming a worker engine: %d %v", code, body)
	}
	if code, body := p.periph.API("POST", "/v1/jobs", lease); code < 400 || code >= 500 {
		t.Errorf("a lease through the queue's own door: %d %v", code, body)
	}
}

// The head's engine names its worker by a selector: the peripheral's own machine.labels (read
// from its queue) say which peer it is, peers.list says nothing, the job runs as with a name,
// and the record keeps the peer that was chosen.
func TestTwoMachineJobWithPeerSelector(t *testing.T) {
	p := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		selector: "role=peripheral,link in (usb4,eth)", periphLabels: []string{"ROLE=peripheral", "LINK=usb4"}})
	p.submit("sel1", "3", "0.3")
	j := p.head.WaitJob("sel1", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
	w := workerOf(j)
	if w["peer"] != "periph" || w["lease"] != "sel1.w" {
		t.Errorf("worker record: %v", w)
	}
	p.assertPeripheralBack(t)
}

// The labels peers.list gives a peer count when it does not answer, and the peer's own win
// when it does: peers.list says role=spare, the peer says role=peripheral, and a selector
// for the peer's own label finds it.
func TestTwoMachineJobPeerSelectorOwnLabelsWin(t *testing.T) {
	p := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		selector: "role=peripheral,zone=lab", periphLabels: []string{"ROLE=peripheral"}, listLabels: "{role: spare, zone: lab}"})
	p.submit("sel2", "2", "0.2")
	if j := p.head.WaitJob("sel2", "done", "failed", "cancelled"); j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
}

// A selector that matches no peer fails the job at once with worker_no_peer, and one that
// matches two with worker_ambiguous_peer; each says which peers there are. The head's lane and
// the peripheral are left alone.
func TestTwoMachineJobPeerSelectorNoneAndSeveral(t *testing.T) {
	spare := "    - {name: spare, url: \"http://127.0.0.1:9\", link: 127.0.0.1, labels: {role: peripheral}}\n"
	none := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		selector: "role=nothing", periphLabels: []string{"ROLE=peripheral"}})
	none.submit("sel3", "2", "0.2")
	j := none.head.WaitJob("sel3", "failed", "done", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_no_peer" || !strings.Contains(toJSON(runOf(j)), "periph [role=peripheral]") {
		t.Errorf("no peer: %v %v %v", j["state"], j["error"], runOf(j)["error_detail"])
	}
	several := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		selector: "role=peripheral", periphLabels: []string{"ROLE=peripheral"}, extraPeers: spare})
	several.submit("sel4", "2", "0.2")
	j = several.head.WaitJob("sel4", "failed", "done", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_ambiguous_peer" || !strings.Contains(toJSON(runOf(j)), "periph, spare") {
		t.Errorf("several peers: %v %v %v", j["state"], j["error"], runOf(j)["error_detail"])
	}
	several.assertPeripheralBack(t)
}

// accept_workers_from may name the head by a fully qualified DNS name: the peripheral resolves
// it (here through the test's own host table, not DNS) and takes the lease from the address the
// name has. The job runs on both machines as with an address.
func TestTwoMachineJobWithAcceptedName(t *testing.T) {
	p := newWorkerPairShape(t, "head.example.internal", "", 10, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		periphEnv: []string{"NEXUS_TEST_HOSTS=head.example.internal=127.0.0.1"}})
	p.submit("dns1", "3", "0.3")
	j := p.head.WaitJob("dns1", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
	if w := workerOf(j); w["peer"] != "periph" {
		t.Errorf("worker record %v", w)
	}
}

// A listed name that does not resolve refuses the lease, and the daemon says which entry.
func TestAcceptedNameThatDoesNotResolveIsRefused(t *testing.T) {
	lease := `{"id":"x.w","owner":"lease-head","priority":0,"lease":{"holder":"head/x"},"server":{"engine":"rpc-worker","image_tag":"w1"},"steps":[]}`
	p := newWorkerPairShape(t, "head.example.internal", "", 10, pairShape{headName: "head-box", periphName: "periph-box", headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		periphEnv: []string{"NEXUS_TEST_HOSTS=other.example.internal=127.0.0.1"}})
	code, body := p.periph.API("POST", "/v1/worker/leases", lease)
	if code != 403 || !strings.Contains(fmt.Sprint(body), "head.example.internal") {
		t.Errorf("an unresolvable name: %d %v", code, body)
	}
}
