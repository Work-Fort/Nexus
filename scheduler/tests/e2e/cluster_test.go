package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// clusterOf is a head and two members over the real binary, all on 127.0.0.1: each member
// builds (buildDaemon: room for one 24 GiB build beside Gufo's 16) and takes placements from
// 127.0.0.1; the head has no builds of its own and places every build (place_builds).
func clusterOf(t *testing.T) (head, m1, m2 *Daemon) {
	t.Helper()
	m1, m2 = buildDaemon(t, true), buildDaemon(t, true)
	head = NewDaemonDir(t)
	for _, m := range []struct {
		d    *Daemon
		name string
	}{{m1, "m1"}, {m2, "m2"}} {
		m.d.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=" + m.name)
		m.d.AppendConfig("peers:\n  accept_workers_from: [127.0.0.1]\ncluster:\n  role: member\n")
		must(t, os.WriteFile(filepath.Join(m.d.dir, "hold"), nil, 0o600))
	}
	head.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=head")
	head.AppendConfig(`peers:
  list:
    - {name: m1, url: "http://` + m1.addr + `"}
    - {name: m2, url: "http://` + m2.addr + `"}
cluster:
  role: head
  members: [m1, m2]
  poll_s: 1
  place_builds: true
`)
	m1.Start()
	m2.Start()
	head.Start()
	return head, m1, m2
}

// waitCluster polls a head's job until ok holds for its cluster record.
func waitCluster(t *testing.T, d *Daemon, id, what string, ok func(job, c map[string]any) bool) map[string]any {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, job := d.API("GET", "/v1/jobs/"+id, "")
		c, _ := job["run"].(map[string]any)["cluster"].(map[string]any)
		if c == nil {
			c = map[string]any{}
		}
		if ok(job, c) {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %s never: %v %v\n%s", id, what, job["state"], c, d.Log())
		}
	}
}

// A head over two members: a build goes to the head (nexus build) and is placed on the
// first member, a second on the other, a third waits in the head's cluster queue (late binding:
// no member can start it) and says why; when a build ends it is placed on the member that keeps
// its workspace; the head mirrors the members' states, shows them in list --cluster and its
// queue, sends the artifact reads through to the member, carries on after its own restart, and
// a member's job says which head placed it.
func TestClusterHeadAndMembers(t *testing.T) {
	head, m1, m2 := clusterOf(t)

	for _, id := range []string{"b1", "b2"} {
		if out, code := head.CLI("build", "app", "main", "--repo", "demo", "--param", "package=server", "--id", id, "--owner", "e2e"); code != 0 || !strings.Contains(out, "queued build "+id) {
			t.Fatalf("build %s: %d %s", id, code, out)
		}
		waitCluster(t, head, id, "placed", func(job, c map[string]any) bool { return job["state"] == "running" && c["member"] != nil })
	}
	c1 := waitCluster(t, head, "b1", "on m1", func(_, c map[string]any) bool { return c["member"] == "m1" && c["member_state"] == "running" })
	c2 := waitCluster(t, head, "b2", "on m2", func(_, c map[string]any) bool { return c["member"] == "m2" && c["member_state"] == "running" })
	if c1["member_job"] != "b1.p1" || c2["member_job"] != "b2.p1" {
		t.Errorf("member jobs: %v %v", c1, c2)
	}
	_, mj := m1.API("GET", "/v1/jobs/b1.p1", "")
	if pb, _ := mj["spec"].(map[string]any)["placed_by"].(map[string]any); pb["head"] != "head" || pb["job"] != "b1" {
		t.Errorf("placed_by on the member: %v", mj["spec"])
	}

	// a third build: neither member can start it now, so it stays on the head
	if code, body := head.API("POST", "/v1/jobs", `{"id":"b3","owner":"e2e","build":{"profile":"app","repo":"demo","ref":"main","params":{"package":"server"}}}`); code != 201 {
		t.Fatalf("submit b3: %d %v", code, body)
	}
	waitCluster(t, head, "b3", "says why it waits", func(job, c map[string]any) bool {
		w, _ := c["waiting"].(string)
		return job["state"] == "pending" && strings.Contains(w, "m1 (") && strings.Contains(w, "m2 (") && strings.Contains(w, "not enough room")
	})
	if code, _ := m1.API("GET", "/v1/jobs/b3.p1", ""); code != 404 {
		t.Errorf("b3 was queued on a member: %d", code)
	}
	out, code := head.CLI("list", "--cluster")
	if code != 0 || !strings.Contains(out, "b1.p1") || !strings.Contains(out, "unplaced") || !strings.Contains(out, "m2") {
		t.Errorf("list --cluster: %d\n%s", code, out)
	}
	if out, _ := head.CLI("status", "b1"); !strings.Contains(out, "Cluster: build job, on m1 as b1.p1, running") {
		t.Errorf("status b1:\n%s", out)
	}
	if out, _ := m1.CLI("status", "b1.p1"); !strings.Contains(out, "Placed by: head/b1") {
		t.Errorf("status on the member:\n%s", out)
	}
	_, q := head.API("GET", "/v1/queue", "")
	cl, _ := q["cluster"].(map[string]any)
	if un, _ := cl["unplaced"].([]any); len(un) != 1 {
		t.Errorf("the head's queue cluster: %v", cl)
	}

	// the head restarts; it finds its placements and goes on mirroring them
	head.Stop()
	head.Start()

	// b1 ends on m1; b3 goes to m1, which keeps its workspace
	must(t, os.Remove(filepath.Join(m1.dir, "hold")))
	waitCluster(t, head, "b1", "done", func(job, _ map[string]any) bool { return job["state"] == "done" })
	c3 := waitCluster(t, head, "b3", "placed", func(_, c map[string]any) bool { return c["member"] != nil })
	if c3["member"] != "m1" || !strings.Contains(c3["reason"].(string), "keeps a workspace of it") {
		t.Errorf("b3: %v", c3)
	}
	head.WaitJob("b3", "done")

	// the artifacts of b1, read on the head, come from m1
	code, list := head.API("GET", "/v1/jobs/b1/artifacts", "")
	arts, _ := list["artifacts"].([]any)
	if code != 200 || len(arts) != 1 {
		t.Fatalf("artifacts through the head: %d %v", code, list)
	}
	resp, err := http.Get("http://" + head.addr + "/v1/jobs/b1/artifacts/content?name=target/release/server")
	must(t, err)
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || len(b) != 2048 {
		t.Errorf("artifact content through the head: %d, %d bytes", resp.StatusCode, len(b))
	}

	// b2 ends on m2; the head says so on its topic, numbers and ids only
	must(t, os.Remove(filepath.Join(m2.dir, "hold")))
	head.WaitJob("b2", "done")
	sink, _ := os.ReadFile(filepath.Join(head.dir, "ntfy.jsonl"))
	if !strings.Contains(string(sink), "job done b2") || strings.Contains(string(sink), "demo") {
		t.Errorf("the head's notices:\n%s", sink)
	}
}

// A head that is its own member places on itself through the same admission as on any member:
// the build runs as head job b1's member job b1.p1 on the same daemon.
func TestClusterHeadIsItsOwnMember(t *testing.T) {
	d := buildDaemon(t, true)
	d.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=solo")
	d.AppendConfig(`peers:
  accept_workers_from: [127.0.0.1]
  list:
    - {name: solo, url: "http://` + d.addr + `"}
cluster:
  role: head
  members: [solo]
  poll_s: 1
`)
	d.Start()
	if code, body := d.API("POST", "/v1/jobs", `{"id":"b1","owner":"e2e","place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`); code != 201 {
		t.Fatalf("submit: %d %v", code, body)
	}
	c := waitCluster(t, d, "b1", "placed on itself", func(_, c map[string]any) bool { return c["member"] == "solo" })
	if c["member_job"] != "b1.p1" {
		t.Errorf("placement: %v", c)
	}
	d.WaitJob("b1.p1", "done")
	d.WaitJob("b1", "done")
}

// A cluster job over the real binary: a head and two members on 127.0.0.1, the head's engine
// with a worker on every member (the fake worker engine, each on its own port, told by
// peers.list worker_port). One member runs a job of its own when the cluster job arrives: the
// other holds at once, that one drains first, and its new job waits "held for cluster job"; the
// cluster job runs with both workers on its engine's command line; then every hold is released,
// both members are back to their baselines, and the held job runs. The workers are reached on
// cluster.links (peers.list's links lead nowhere): m1 on its best link of two (the measured one).
// Then a cluster job that asks for two machines holds m1 alone (its pair is the faster), while
// m2 runs a job of its own, and its engine is given m1's worker only.
func TestClusterJobEndToEnd(t *testing.T) {
	head := NewDaemonDir(t)
	members := map[string]*Daemon{"m1": NewDaemonDir(t), "m2": NewDaemonDir(t)}
	ports := map[string]string{}
	for _, name := range []string{"m1", "m2"} {
		d := members[name]
		d.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=" + name)
		id := strings.Repeat("7c", 32)
		must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(rpcImage+":w1 "+id+"\n"), 0o600))
		port := strings.TrimSpace(d.Machine("port"))
		ports[name] = port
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
peers:
  accept_workers_from: [127.0.0.1]
  lease: {ttl_s: 10, heartbeat_s: 2}
cluster:
  role: member
`)
	}
	head.SetEnv("NEXUS_SCHEDULER__MACHINE__NAME=head")
	must(t, os.WriteFile(filepath.Join(head.dir, "machine", "images"), []byte(rpcImage+":t1 "+strings.Repeat("7c", 32)+"\n"), 0o600))
	head.AppendConfig(`  llama_rpc:
    unit: nexus-llama-rpc
    image_name: ` + rpcImage + `
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    health_timeout_min: 1
    allowed_flags: ["--model", "--ctx-size"]
    model_flags: ["--model"]
    worker: {peer: m1, engine: rpc-worker, port: ` + ports["m1"] + `}
peers:
  list:
    - {name: m1, url: "http://` + members["m1"].addr + `", link: 192.0.2.9, worker_port: ` + ports["m1"] + `}
    - {name: m2, url: "http://` + members["m2"].addr + `", link: 192.0.2.9, worker_port: ` + ports["m2"] + `}
  lease: {ttl_s: 10, heartbeat_s: 2, link_timeout_s: 5, retry_window_min: 1}
cluster:
  role: head
  members: [m1, m2]
  poll_s: 1
  links:
    - machines: [head, m1]
      links:
        - {name: bare, addresses: [192.0.2.1, 192.0.2.9]}
        - {name: fast, addresses: [127.0.0.1, 127.0.0.1], rails: 2, rdma_gbps: 40, measured_at: 2026-12-06}
    - machines: [m2, head]
      links:
        - {addresses: [127.0.0.1, 127.0.0.1], ip_gbps: 10}
`)
	members["m1"].Start()
	members["m2"].Start()
	head.Start()

	// m1 is busy with a job of its own
	busy := filepath.Join(members["m1"].dir, "busy")
	must(t, os.WriteFile(busy, nil, 0o600))
	if code, body := members["m1"].API("POST", "/v1/jobs", `{"id":"own","owner":"e2e","server":"baseline","steps":[{"tool":"model_fetch","args":["exp1","--spans","1","--ignore-server","--hold",`+fmt.Sprintf("%q", busy)+`]}]}`); code != 201 {
		t.Fatalf("submit own: %d %v", code, body)
	}
	members["m1"].WaitJob("own", "running")

	doc := strings.Replace(jobDoc("cj", twoMachineJob, 0, "--spans", "2", "--sleep", "0.2"), `{"id"`, `{"place":{"cluster":true},"id"`, 1)
	if code, body := head.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit cj: %d %v", code, body)
	}
	head.WaitQueue("m2 holds, m1 drains", func(q map[string]any) bool {
		c, _ := q["cluster"].(map[string]any)
		job, _ := c["job"].(map[string]any)
		h, _ := job["hold"].(map[string]any)
		ms, _ := h["members"].([]any)
		if len(ms) != 2 {
			return false
		}
		a, b := ms[0].(map[string]any), ms[1].(map[string]any)
		w, _ := a["waiting"].(string)
		return h["phase"] == "draining" && b["state"] == "granted" && strings.Contains(w, "main job own")
	})
	if code, body := members["m1"].API("POST", "/v1/jobs", jobDoc("later", `"baseline"`, 0, "--spans", "1")); code != 201 {
		t.Fatalf("submit later: %d %v", code, body)
	}
	members["m1"].WaitQueue("m1 says it is held", func(q map[string]any) bool { return q["held_for"] == "held for cluster job head/cj" })
	if out, _ := members["m1"].CLI("status", "later"); !strings.Contains(out, "held for cluster job head/cj") {
		t.Errorf("the held job's status:\n%s", out)
	}
	if out, _ := head.CLI("list", "--cluster"); !strings.HasPrefix(out, "Cluster job cj: draining: m1 waiting (draining: main job own); m2 granted") {
		t.Errorf("list --cluster:\n%s", out)
	}

	must(t, os.Remove(busy))
	j := head.WaitJob("cj", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("cj: %v %v %v\nhead:\n%s", j["state"], j["error"], runOf(j)["error_detail"], head.Log())
	}
	flags, _ := runOf(j)["server_flags"].(string)
	if !strings.HasSuffix(strings.TrimSpace(flags), "--rpc 127.0.0.1:"+ports["m1"]+",127.0.0.1:"+ports["m2"]) {
		t.Errorf("the head engine's flags: %q", flags)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, j = head.API("GET", "/v1/jobs/cj", "")
		if h, _ := runOf(j)["hold"].(map[string]any); h["phase"] == "released" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the holds were not released: %v", runOf(j)["hold"])
		}
	}
	for name, d := range members {
		if lease := d.WaitJob("cj.h", "done", "failed", "cancelled"); lease["state"] != "done" {
			t.Errorf("%s's hold: %v %v", name, lease["state"], lease["error"])
		}
		if log := d.Machine("engine.log"); !strings.Contains(log, "start nexus-rpc-worker") || !strings.Contains(log, "stop nexus-rpc-worker") {
			t.Errorf("%s's worker:\n%s", name, log)
		}
	}
	later := members["m1"].WaitJob("later", "done")
	if later["started_at"].(string) < j["finished_at"].(string) {
		t.Errorf("m1's job started before the cluster job ended: %v < %v", later["started_at"], j["finished_at"])
	}
	h, _ := runOf(j)["hold"].(map[string]any)
	if ms, _ := h["members"].([]any); len(ms) != 2 || ms[0].(map[string]any)["link"] != "link fast, 40 Gb/s rdma" || ms[1].(map[string]any)["link"] != "link, 10 Gb/s ip" {
		t.Errorf("the links the workers were reached on: %v", h["members"])
	}

	// two machines: m1 alone is held (40 Gb/s against m2's 10), m2 runs its own job meanwhile
	must(t, os.WriteFile(busy, nil, 0o600))
	if code, body := members["m2"].API("POST", "/v1/jobs", `{"id":"own2","owner":"e2e","server":"baseline","steps":[{"tool":"model_fetch","args":["exp1","--spans","1","--ignore-server","--hold",`+fmt.Sprintf("%q", busy)+`]}]}`); code != 201 {
		t.Fatalf("submit own2: %d %v", code, body)
	}
	members["m2"].WaitJob("own2", "running")
	doc = strings.Replace(jobDoc("cj2", twoMachineJob, 0, "--spans", "2", "--sleep", "0.2"), `{"id"`, `{"place":{"cluster":true,"machines":2},"id"`, 1)
	if code, body := head.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit cj2: %d %v", code, body)
	}
	j = head.WaitJob("cj2", "done", "failed", "cancelled")
	if j["state"] != "done" {
		t.Fatalf("cj2: %v %v %v\nhead:\n%s", j["state"], j["error"], runOf(j)["error_detail"], head.Log())
	}
	flags, _ = runOf(j)["server_flags"].(string)
	if !strings.HasSuffix(strings.TrimSpace(flags), "--rpc 127.0.0.1:"+ports["m1"]) {
		t.Errorf("cj2's engine flags: %q", flags)
	}
	h, _ = runOf(j)["hold"].(map[string]any)
	if ms, _ := h["members"].([]any); len(ms) != 1 || ms[0].(map[string]any)["member"] != "m1" || h["reason"] != "member m1: bottleneck 40 Gb/s rdma (2 links, partly measured)" {
		t.Errorf("cj2's hold: %v", h)
	}
	if _, own2 := members["m2"].API("GET", "/v1/jobs/own2", ""); own2["state"] != "running" {
		t.Errorf("m2's own job: %v", own2["state"])
	}
	if code, _ := members["m2"].API("GET", "/v1/jobs/cj2.h", ""); code != 404 {
		t.Errorf("m2 was asked for a hold: %d", code)
	}
	if out, _ := head.CLI("status"); !strings.Contains(out, "head - m1 = 40 Gb/s rdma (2 links, partly measured): link bare 192.0.2.1 - 192.0.2.9, not measured; link fast 127.0.0.1 - 127.0.0.1, 2 rails, 40 Gb/s rdma (measured 2026-12-06)") {
		t.Errorf("status on the head:\n%s", out)
	}
	must(t, os.Remove(busy))
	members["m2"].WaitJob("own2", "done")
}
