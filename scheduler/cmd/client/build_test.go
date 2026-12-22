package client

import (
	"strings"
	"testing"
)

// The lines status adds for the builds, the memory claims and a build job.
func TestBuildLines(t *testing.T) {
	q := `{"builds":[{"id":"b1"}],"builds_pending":2,"build_slots":2,"builds_held":"quiet job q1",
	 "memory":{"capacity_gib":120,"reserved_gib":8,"usable_gib":112,"main":"baseline","main_gib":40,"builds":1,"builds_gib":24,"kept_gib":1.5,"free_gib":46.5}}`
	got := strings.Join(BuildQueueLines([]byte(q)), "\n")
	want := "Builds: 1 of 2 slots running, 2 waiting; held: quiet job q1\nMemory: 66 of 112 GiB claimed (main baseline 40, builds 24, kept workspaces 1.5), 46.5 free; 8 reserved"
	if got != want {
		t.Errorf("queue lines:\n%s\nwant\n%s", got, want)
	}
	if l := BuildQueueLines([]byte(`{"background_slots":1}`)); len(l) != 0 {
		t.Errorf("lines without builds: %v", l)
	}
	j := `{"hold":"waiting for memory: claims 24 GiB","spec":{"build":{"profile":"app","repo":"demo","url":"/x","ref":"main","memory_gib":24}},
	 "run":{"build":{"workspace":"app--demo","reused":true,"commit":"abc","artifacts":[{"name":"a","bytes":3,"sha256":"x"}],"artifact_bytes":3}}}`
	got = strings.Join(BuildJobLines([]byte(j)), "\n")
	want = "Build: app of demo at main, claims 24 GiB, commit abc, workspace app--demo (reused); 1 artifacts, 3 bytes\nHold: waiting for memory: claims 24 GiB"
	if got != want {
		t.Errorf("job lines:\n%s\nwant\n%s", got, want)
	}
}

// The Cluster line of a head's placed job, and the Placed by line of a member's.
func TestClusterLines(t *testing.T) {
	lines := BuildJobLines([]byte(`{"spec":{"place":{"lane":"build","selector":"role=builder"}},"run":{"cluster":{"waiting":"no member can start it now: m1 (every build slot in use)"}}}`))
	if len(lines) != 1 || lines[0] != "Cluster: build job for role=builder, not placed yet (no member can start it now: m1 (every build slot in use))" {
		t.Errorf("unplaced: %q", lines)
	}
	lines = BuildJobLines([]byte(`{"spec":{"place":{"lane":"build"}},"run":{"cluster":{"member":"m2","member_job":"b.p2","member_state":"running","steps":3,"steps_done":1,"placements":2}}}`))
	if len(lines) != 1 || lines[0] != "Cluster: build job, on m2 as b.p2, running, 1 of 3 steps; placement 2" {
		t.Errorf("placed: %q", lines)
	}
	lines = BuildJobLines([]byte(`{"spec":{"placed_by":{"head":"head","job":"b"}}}`))
	if len(lines) != 1 || lines[0] != "Placed by: head/b" {
		t.Errorf("placed by: %q", lines)
	}
}

// A cluster job's line, on the job and in the head's queue, and a member's Held line.
func TestClusterJobLines(t *testing.T) {
	lines := BuildJobLines([]byte(`{"id":"cj","state":"pending","spec":{"cluster_job":true},"run":{"hold":{"phase":"draining","members":[{"member":"m1","state":"waiting","waiting":"draining: build b1"},{"member":"m2","state":"granted","evicted":"evicted 2 workspaces, 40 GiB, for cluster job head/cj"}]}}}`))
	if len(lines) != 1 || lines[0] != "Cluster job cj: draining: m1 waiting (draining: build b1); m2 granted (evicted 2 workspaces, 40 GiB, for cluster job head/cj)" {
		t.Errorf("job: %q", lines)
	}
	q := strings.Join(BuildQueueLines([]byte(`{"held_for":"held for cluster job head/cj","cluster":{"members":[],"unplaced":[],"placed":[],"job":{"id":"cj","state":"running","hold":{"phase":"held","members":[{"member":"m1","state":"granted"}]}}}}`)), "\n")
	if q != "Held: held for cluster job head/cj (this machine starts nothing of its own meanwhile)\nCluster job cj: held: m1 granted" {
		t.Errorf("queue: %q", q)
	}
}

// A cluster job with place.machines: its reason, the link its worker is reached on, its wait for
// a set of members; and the head's link graph in status.
func TestClusterLinkLines(t *testing.T) {
	lines := BuildJobLines([]byte(`{"id":"cj","state":"running","spec":{"cluster_job":true},"run":{"hold":{"phase":"held","reason":"member m2: bottleneck 40 Gb/s rdma","members":[{"member":"m2","state":"granted","address":"10.0.2.2:50052","link":"link back, 40 Gb/s rdma"}]}}}`))
	if len(lines) != 1 || lines[0] != "Cluster job cj: held: m2 granted at 10.0.2.2:50052 on link back, 40 Gb/s rdma [member m2: bottleneck 40 Gb/s rdma]" {
		t.Errorf("held: %q", lines)
	}
	lines = BuildJobLines([]byte(`{"id":"cj","state":"pending","spec":{"cluster_job":true},"run":{"hold":{"phase":"waiting","waiting":"no 2 machines with links to head answer now (0 of 1 members can be held): m2 does not answer","members":[]}}}`))
	if len(lines) != 1 || lines[0] != "Cluster job cj: waiting: no 2 machines with links to head answer now (0 of 1 members can be held): m2 does not answer" {
		t.Errorf("waiting: %q", lines)
	}
	q := strings.Join(BuildQueueLines([]byte(`{"cluster":{"members":[],"unplaced":[],"placed":[],"links":[
		{"machines":["head","m2"],"links":[{"name":"back","addresses":["10.0.2.1","10.0.2.2"],"rails":2,"rdma_gbps":40,"ip_gbps":31.5,"measured_at":"2026-12-05"},{"addresses":["10.0.3.1","10.0.3.2"],"rails":1}]}]}}`)), "\n")
	if q != "Cluster links (cluster.links):\n  head - m2 = 40 Gb/s rdma (2 links, partly measured): link back 10.0.2.1 - 10.0.2.2, 2 rails, 40 Gb/s rdma, 31.5 Gb/s ip (measured 2026-12-05); link 10.0.3.1 - 10.0.3.2, not measured" {
		t.Errorf("status: %q", q)
	}
}

// A retried cloud build shows its attempt and how each earlier one ended.
func TestCloudAttemptsLine(t *testing.T) {
	j := `{"spec":{"build":{"profile":"cloud-hello","repo":"demo","ref":"main","memory_gib":2}},
	 "run":{"build":{"cloud_task":"nexus-c-j1-a3","cloud_attempts":[{"task":"nexus-c-j1","code":"cloud_interrupted"},{"task":"nexus-c-j1-a2","code":"cloud_capacity"}]}}}`
	lines := BuildJobLines([]byte(j))
	want := "Cloud attempts: 3 (earlier: 1 cloud_interrupted, 2 cloud_capacity), task nexus-c-j1-a3"
	if len(lines) != 2 || lines[1] != want {
		t.Errorf("lines = %q, want second %q", lines, want)
	}
}
