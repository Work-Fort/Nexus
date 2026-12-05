package e2e

import (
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
		m.d.SetEnv("NEXUS_MACHINE__NAME=" + m.name)
		m.d.AppendConfig("peers:\n  accept_workers_from: [127.0.0.1]\ncluster:\n  role: member\n")
		must(t, os.WriteFile(filepath.Join(m.d.dir, "hold"), nil, 0o600))
	}
	head.SetEnv("NEXUS_MACHINE__NAME=head")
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
	d.SetEnv("NEXUS_MACHINE__NAME=solo")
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
