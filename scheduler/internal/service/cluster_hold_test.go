package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// multiProc is a head's line to several members that live in the same test, by name.
type multiProc struct{ m map[string]*inProc }

func (p *multiProc) of(peer string) *inProc { return p.m[peer] }
func (p *multiProc) RequestLease(ctx context.Context, peer string, doc json.RawMessage) (domain.LeaseStatus, error) {
	return p.of(peer).RequestLease(ctx, peer, doc)
}
func (p *multiProc) Lease(ctx context.Context, peer, id string) (domain.LeaseStatus, error) {
	return p.of(peer).Lease(ctx, peer, id)
}
func (p *multiProc) Heartbeat(ctx context.Context, peer, id string) (domain.LeaseStatus, error) {
	return p.of(peer).Heartbeat(ctx, peer, id)
}
func (p *multiProc) Release(ctx context.Context, peer, id string) error {
	return p.of(peer).Release(ctx, peer, id)
}
func (p *multiProc) Journal(ctx context.Context, peer, id string) (string, error) {
	return p.of(peer).Journal(ctx, peer, id)
}
func (p *multiProc) Known(peer string) bool { return p.m[peer] != nil }
func (p *multiProc) Labels(context.Context, string) (map[string]string, error) {
	return nil, domain.ErrPeerUnreachable
}

// holdCluster is a head and two members over fake machines: the head places through fake
// members (placement) and holds the real member services in process (holds).
type holdCluster struct {
	head   *env
	place  *fakeMembers
	m      map[string]*env
	line   *multiProc
	stops  []func()
	marker string
}

func newHoldCluster(t *testing.T, members ...func(*env)) *holdCluster {
	t.Helper()
	hc := &holdCluster{m: map[string]*env{}, line: &multiProc{m: map[string]*inProc{}}}
	for i, name := range []string{"m1", "m2"} {
		e := newEnv(t)
		e.cfg.MachineName = name
		e.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterMember}
		// The head's hold docs ask no TTL, so the members' own applies. 20 s, not 5 s: under
		// -race the head can go a few seconds between its holds being granted and the job
		// starting without renewing them. No test here waits on a member's lease expiring.
		e.cfg.Workers.LeaseTTL = 20 * time.Second
		if i < len(members) && members[i] != nil {
			members[i](e)
		}
		e.build()
		hc.m[name] = e
		hc.line.m[name] = &inProc{svc: e.svc}
	}
	h := newEnv(t)
	hc.place = newFakeMembers("m1", "m2")
	h.cluster = hc.place
	h.peers = hc.line
	h.cfg.MachineName = "head"
	h.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterHead, Members: []string{"m1", "m2"}, Poll: 30 * time.Millisecond, DrainMax: time.Hour}
	h.cfg.Workers = service.WorkerConfig{Poll: 40 * time.Millisecond, Heartbeat: 100 * time.Millisecond, LeaseTTL: 600 * time.Millisecond,
		RetryWindow: 600 * time.Millisecond, ReleaseWait: 600 * time.Millisecond, Links: map[string]string{"m1": "127.0.0.1", "m2": "127.0.0.1"}}
	h.build()
	hc.head = h
	return hc
}

func (hc *holdCluster) start() {
	for _, e := range []*env{hc.m["m1"], hc.m["m2"], hc.head} {
		hc.stops = append(hc.stops, e.startRunner())
	}
}

func (hc *holdCluster) stop() {
	for _, s := range hc.stops {
		s()
	}
	hc.stops = nil
}

func (hc *holdCluster) logs() string {
	return "head:\n" + hc.head.logs.String() + "\nm1:\n" + hc.m["m1"].logs.String() + "\nm2:\n" + hc.m["m2"].logs.String()
}

// clusterJob submits a cluster job to the head: a step that waits while the file hold exists.
func (hc *holdCluster) clusterJob(id, hold string) {
	hc.head.t.Helper()
	doc := hc.head.doc(id, `"baseline"`, 0, "fake", "--spans", "1", "--hold", hold)
	hc.head.submit(strings.Replace(doc, `{"id"`, `{"place":{"cluster":true},"id"`, 1))
}

// hold is the head's record of a cluster job's holds, as the service shows it.
func (hc *holdCluster) hold(id string) *domain.ClusterHold {
	d, err := hc.head.svc.Get(context.Background(), id)
	if err != nil {
		hc.head.t.Fatal(err)
	}
	return d.Run.Hold
}

func listHold(e *env, id string) string {
	jobs, _, _ := e.svc.List(context.Background(), domain.JobFilter{})
	for _, j := range jobs {
		if j.ID == id {
			return j.Hold
		}
	}
	return ""
}

func holdFile(t *testing.T, name string) string {
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func waitUntil(t *testing.T, hc *holdCluster, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	h, _ := json.Marshal(hc.hold("cj"))
	t.Fatalf("never: %s\nhold: %s\n%s", what, h, hc.logs())
}

// A cluster job drains the members: the head stops placing, asks each member for a hold, an
// idle member holds at once (its model server stopped) while a busy one finishes its main job
// first, and every member's own new jobs wait, saying so; the job runs once every member holds,
// then every hold is released, the members go back to their baselines and their jobs run.
func TestClusterJobDrainsHoldsAndReleases(t *testing.T) {
	t.Parallel()
	hc := newHoldCluster(t)
	m1, m2 := hc.m["m1"], hc.m["m2"]
	busyHold, jobHold := holdFile(t, "busy"), holdFile(t, "cj")
	m1.add("busy", `"baseline"`, 0, "--spans", "1", "--hold", busyHold)
	hc.start()
	defer hc.stop()
	m1.waitState("busy", domain.JobRunning)

	hc.clusterJob("cj", jobHold)
	hc.head.submit(placedBuild) // placement waits for the cluster job
	waitUntil(t, hc, "m2 holds and m1 drains", func() bool {
		h := hc.hold("cj")
		return h != nil && len(h.Members) == 2 && h.Members[1].State == domain.WorkerGranted && strings.Contains(h.Members[0].Waiting, "draining: main job busy")
	})
	if h := hc.hold("cj"); h.Phase != domain.HoldDraining || hc.head.job("cj").State != domain.JobPending {
		t.Errorf("the job runs before m1 drained: %+v", h)
	}
	if strings.TrimSpace(m2.read("state")) != "inactive" {
		t.Error("m2's model server runs while it holds")
	}
	m1.add("direct1", `"baseline"`, 0, "--spans", "1")
	m2.add("direct2", `"baseline"`, 0, "--spans", "1")
	waitUntil(t, hc, "direct submissions held", func() bool {
		return listHold(m1, "direct1") == "held for cluster job head/cj" && listHold(m2, "direct2") == "held for cluster job head/cj"
	})
	if q, _ := m2.svc.Queue(context.Background()); q.HeldFor != "held for cluster job head/cj" {
		t.Errorf("m2's queue: held_for %q", q.HeldFor)
	}
	if q, _ := hc.head.svc.Queue(context.Background()); q.Cluster == nil || q.Cluster.Job == nil || q.Cluster.Job.ID != "cj" || len(q.Cluster.Unplaced) != 1 || q.Cluster.Unplaced[0].Waiting != "draining for cluster job cj" {
		t.Errorf("the head's cluster: %+v", q.Cluster)
	}
	if hc.place.admitted() != "" {
		t.Errorf("placed during the drain: %s", hc.place.admitted())
	}

	_ = os.Remove(busyHold)
	m1.waitState("busy", domain.JobDone)
	hc.head.waitState("cj", domain.JobRunning)
	if h := hc.hold("cj"); h.Phase != domain.HoldHeld || h.AcquiredAt == nil {
		t.Errorf("held: %+v", h)
	}
	if q, _ := hc.head.svc.Queue(context.Background()); q.Cluster.Unplaced[0].Waiting != "held for cluster job cj" {
		t.Errorf("the gate while held: %+v", q.Cluster.Unplaced)
	}
	_ = os.Remove(jobHold)
	hc.head.waitState("cj", domain.JobDone)
	waitUntil(t, hc, "the holds released", func() bool { h := hc.hold("cj"); return h.Phase == domain.HoldReleased })
	for _, m := range []*env{m1, m2} {
		eq(t, "the hold on the member", m.job("cj.h").State, domain.JobDone)
	}
	m1.waitState("direct1", domain.JobDone)
	m2.waitState("direct2", domain.JobDone)
	before(t, "m1's job ended before the cluster job started", m1.job("busy").FinishedAt, hc.head.job("cj").StartedAt)
	before(t, "the cluster job ended before m2's direct job started", hc.head.job("cj").FinishedAt, m2.job("direct2").StartedAt)
	waitUntil(t, hc, "placement goes on", func() bool { return hc.place.admitted() != "" })
}

// A drain that lasts past drain_max_min fails the job with drain_timeout, releases every hold
// (the one granted and the one waiting), and lifts the gate.
func TestClusterJobDrainTimeout(t *testing.T) {
	t.Parallel()
	hc := newHoldCluster(t)
	hc.head.cfg.Policy.Cluster.DrainMax = 400 * time.Millisecond
	hc.head.build()
	m1, m2 := hc.m["m1"], hc.m["m2"]
	busyHold := holdFile(t, "busy")
	m1.add("busy", `"baseline"`, 0, "--spans", "1", "--hold", busyHold)
	hc.start()
	defer hc.stop()
	defer os.Remove(busyHold)
	m1.waitState("busy", domain.JobRunning)
	hc.clusterJob("cj", holdFile(t, "cj"))
	hc.head.waitState("cj", domain.JobFailed)
	j := hc.head.job("cj")
	if j.Error != domain.CodeDrainTimeout || !strings.Contains(j.Run.ErrorDetail, "m1 (draining: main job busy)") {
		t.Errorf("failed: %s %q", j.Error, j.Run.ErrorDetail)
	}
	waitUntil(t, hc, "the holds released", func() bool { return hc.hold("cj").Over() })
	waitUntil(t, hc, "the members' holds over", func() bool {
		return m1.job("cj.h").State.Terminal() && m2.job("cj.h").State.Terminal()
	})
	m2.add("after", `"baseline"`, 0, "--spans", "1")
	m2.waitState("after", domain.JobDone)
	eq(t, "m1's own job runs on", m1.job("busy").State, domain.JobRunning)
}

// A member lost while the cluster job runs fails the job as a lost peripheral fails a
// two-machine job (worker_unavailable), and the other member's hold is released.
func TestClusterJobMemberLost(t *testing.T) {
	t.Parallel()
	hc := newHoldCluster(t)
	jobHold := holdFile(t, "cj")
	defer os.Remove(jobHold)
	hc.start()
	defer hc.stop()
	hc.clusterJob("cj", jobHold)
	hc.head.waitState("cj", domain.JobRunning)
	hc.line.m["m1"].down.Store(true)
	hc.head.waitState("cj", domain.JobFailed)
	j := hc.head.job("cj")
	if j.Error != domain.CodeWorkerUnavailable || !strings.Contains(j.Run.ErrorDetail, "m1: ") {
		t.Errorf("failed: %s %q", j.Error, j.Run.ErrorDetail)
	}
	waitUntil(t, hc, "m2's hold released", func() bool { return hc.m["m2"].job("cj.h").State == domain.JobDone })
}

// preemptEnv is a build member whose builds wait on a file.
func preemptBuild(t *testing.T, preemptible bool) (*buildEnv, string) {
	be := newBuildEnv(t, 8)
	hold := be.holdBuilds()
	be.prof.Preemptible = preemptible
	be.ws.(*workspace.Root).BytesFunc = func(string) int64 { return 20 << 30 } // every workspace holds 20 GiB
	be.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterMember}
	be.cfg.Workers.LeaseTTL = 5 * time.Second
	be.build()
	return be, hold
}

// Preemption is off by default: a running build is waited for. With cluster.preempt_builds, a
// running build of a preemptible profile is paused when the hold arrives and goes on after the
// cluster job; a build of a profile that is not preemptible is waited for all the same. When
// the hold takes the member, every workspace no build uses is evicted, a kept one and the
// paused or ended build's, and the head shows it; the paused build goes on from its fetch.
func TestClusterJobPreemption(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                 string
		preempt, preemptible bool
		paused               bool
	}{
		{"off", false, true, false},
		{"on, preemptible", true, true, true},
		{"on, not preemptible", true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			be, buildHold := preemptBuild(t, c.preemptible)
			hc := newHoldCluster(t)
			hc.m["m1"] = be.env
			hc.line.m["m1"] = &inProc{svc: be.svc}
			hc.head.cfg.Policy.Cluster.PreemptBuilds = c.preempt
			hc.head.build()
			if err := os.MkdirAll(filepath.Join(be.wsRoot, "old-build"), 0o700); err != nil {
				t.Fatal(err)
			}
			be.submit(be.buildDoc("b1", "main"))
			hc.start()
			defer hc.stop()
			waitUntil(t, hc, "the build runs", func() bool { return be.job("b1").State == domain.JobRunning && len(be.queue().Builds) == 1 })
			jobHold := holdFile(t, "cj")
			hc.clusterJob("cj", jobHold)
			if c.paused {
				waitUntil(t, hc, "the cluster job runs", func() bool { return hc.head.job("cj").State == domain.JobRunning })
				eq(t, "the build", be.job("b1").State, domain.JobPaused)
			} else {
				waitUntil(t, hc, "m1 drains for the build", func() bool {
					h := hc.hold("cj")
					return h != nil && len(h.Members) == 2 && strings.Contains(h.Members[0].Waiting, "draining: build b1")
				})
				eq(t, "the cluster job waits", hc.head.job("cj").State, domain.JobPending)
				_ = os.Remove(buildHold)
				hc.head.waitState("cj", domain.JobRunning)
			}
			if ev := hc.hold("cj").Members[0].Evicted; ev != "evicted 2 workspaces, 40 GiB, for cluster job head/cj" {
				t.Errorf("m1's eviction: %q", ev)
			}
			if ws, _ := be.ws.List(); len(ws) != 0 {
				t.Errorf("workspaces left under the hold: %+v\nLOGS:\n%s", ws, be.logs.String())
			}
			_ = os.Remove(jobHold)
			_ = os.Remove(buildHold)
			hc.head.waitState("cj", domain.JobDone)
			waitUntil(t, hc, "the build ends", func() bool { return be.done("b1") })
			if c.paused {
				before(t, "the build went on after the cluster job", hc.head.job("cj").FinishedAt, be.job("b1").FinishedAt)
				if !strings.Contains(be.logs.String(), "the build's workspace is gone; it starts again with the fetch") {
					t.Error("the paused build did not start again from its fetch")
				}
			}
		})
	}
}

// A cluster job is only for a head, for the main lane; it is quiet; a hold is refused by a
// machine without a cluster block.
func TestClusterJobValidation(t *testing.T) {
	t.Parallel()
	hc := newHoldCluster(t)
	j := hc.head.submit(strings.Replace(hc.head.doc("cj", `"baseline"`, 0, "fake"), `{"id"`, `{"place":{"cluster":true},"id"`, 1))
	if !j.Spec.ClusterJob || !j.Spec.Quiet || j.Spec.LaneName() != domain.LaneMain {
		t.Errorf("spec: %+v", j.Spec)
	}
	if _, err := hc.head.svc.Submit(context.Background(), []byte(`{"owner":"o","place":{"cluster":true},"build":{"profile":"app","repo":"demo","ref":"main"}}`)); err == nil {
		t.Error("a build as a cluster job")
	}
	plain := newEnv(t)
	if _, err := plain.svc.Submit(context.Background(), []byte(strings.Replace(plain.doc("x", `"baseline"`, 0, "fake"), `{"id"`, `{"place":{"cluster":true},"id"`, 1))); err == nil || !strings.Contains(err.Error(), "is for a cluster head") {
		t.Errorf("not a head: %v", err)
	}
	doc := `{"id":"h.h","owner":"lease-head","steps":[],"server":"stopped","lease":{"holder":"head/h","hold":true}}`
	if _, err := plain.svc.SubmitLease(context.Background(), []byte(doc)); err == nil || !strings.Contains(err.Error(), "in no cluster") {
		t.Errorf("a hold without a cluster block: %v", err)
	}
	if _, err := hc.m["m1"].svc.SubmitLease(context.Background(), []byte(doc)); err != nil {
		t.Errorf("a member takes a hold: %v", err)
	}
	if _, err := hc.head.svc.PauseJob(context.Background(), "cj", "", ""); err == nil {
		t.Error("a cluster job paused")
	}
}

func gb(g float64) *float64 { return &g }

// A cluster job that asks for two machines (place.machines) holds only the member best linked
// to the head (cluster.links: m2 at 40 Gb/s, m1 at 10): m1 keeps running its build, a job to
// place goes to m1 while m2 is held, and the head's cluster says why m2 and shows the graph.
func TestClusterJobHoldsOnlyTheBestLinkedMember(t *testing.T) {
	t.Parallel()
	be, buildHold := preemptBuild(t, true)
	hc := newHoldCluster(t)
	hc.m["m1"] = be.env
	hc.line.m["m1"] = &inProc{svc: be.svc}
	set := hc.head.cfg.Policy.Cluster
	set.Self = "head"
	set.Links = []domain.ClusterPair{
		{Machines: [2]string{"head", "m1"}, Links: []domain.ClusterLink{{Addresses: [2]string{"10.0.1.1", "10.0.1.2"}, Rails: 1, RDMAGbps: gb(10)}}},
		{Machines: [2]string{"m2", "head"}, Links: []domain.ClusterLink{{Name: "back", Addresses: [2]string{"10.0.2.2", "10.0.2.1"}, Rails: 2, RDMAGbps: gb(40)}}},
	}
	hc.head.build()
	defer os.Remove(buildHold)
	be.submit(be.buildDoc("b1", "main"))
	hc.start()
	defer hc.stop()
	waitUntil(t, hc, "the build runs", func() bool { return be.job("b1").State == domain.JobRunning })

	jobHold := holdFile(t, "cj")
	hc.machinesJob("cj", 2, jobHold)
	hc.head.waitState("cj", domain.JobRunning)
	h := hc.hold("cj")
	if len(h.Members) != 1 || h.Members[0].Member != "m2" || h.Reason != "member m2: bottleneck 40 Gb/s rdma" {
		t.Errorf("the hold: %+v", h)
	}
	eq(t, "m1's build runs on", be.job("b1").State, domain.JobRunning)
	if _, err := be.svc.Get(context.Background(), "cj.h"); err == nil {
		t.Error("m1 was asked for a hold")
	}
	// placement goes on, on the member that is not held
	hc.head.submit(placedBuild)
	waitUntil(t, hc, "the build is placed on m1", func() bool { return strings.HasPrefix(hc.place.admitted(), "m1:") })
	q, _ := hc.head.svc.Queue(context.Background())
	if q.Cluster == nil || len(q.Cluster.Links) != 2 || q.Cluster.Job == nil || q.Cluster.Job.Hold.Reason != h.Reason {
		t.Errorf("the head's cluster: %+v", q.Cluster)
	}
	_ = os.Remove(jobHold)
	hc.head.waitState("cj", domain.JobDone)
	waitUntil(t, hc, "the hold released", func() bool { return hc.hold("cj").Phase == domain.HoldReleased })
	eq(t, "m1's build runs on", be.job("b1").State, domain.JobRunning)
}

// machinesJob submits a cluster job that asks for n machines.
func (hc *holdCluster) machinesJob(id string, n int, hold string) {
	hc.head.t.Helper()
	doc := hc.head.doc(id, `"baseline"`, 0, "fake", "--spans", "1", "--hold", hold)
	hc.head.submit(strings.Replace(doc, `{"id"`, fmt.Sprintf(`{"place":{"cluster":true,"machines":%d},"id"`, n), 1))
}

// While no set of members with links to the head answers (m1 has no link, m2 does not answer),
// the job waits and says why, nothing is drained and placement goes on; once m2 answers it is
// held and the job runs.
func TestClusterJobWaitsForLinkedMembers(t *testing.T) {
	t.Parallel()
	hc := newHoldCluster(t)
	set := hc.head.cfg.Policy.Cluster
	set.Self = "head"
	set.Links = []domain.ClusterPair{{Machines: [2]string{"head", "m2"}, Links: []domain.ClusterLink{{Addresses: [2]string{"10.0.2.1", "10.0.2.2"}, Rails: 1}}}}
	hc.head.build()
	hc.place.set("m2", func(m *fakeMember) { m.down = true })
	hc.start()
	defer hc.stop()
	jobHold := holdFile(t, "cj")
	defer os.Remove(jobHold)
	hc.machinesJob("cj", 2, jobHold)
	waitUntil(t, hc, "the job waits for m2", func() bool {
		h := hc.hold("cj")
		return h != nil && h.Phase == domain.HoldWaiting && strings.Contains(h.Waiting, "m1 has no link to head") && strings.Contains(h.Waiting, "m2 does not answer")
	})
	if j := listHold(hc.head, "cj"); !strings.Contains(j, "waiting for members: no 2 machines with links to head answer now") {
		t.Errorf("the job's hold text: %q", j)
	}
	hc.head.submit(placedBuild)
	waitUntil(t, hc, "placement goes on", func() bool { return strings.HasPrefix(hc.place.admitted(), "m1:") })
	for _, m := range []string{"m1", "m2"} {
		if _, err := hc.m[m].svc.Get(context.Background(), "cj.h"); err == nil {
			t.Errorf("%s was asked for a hold", m)
		}
	}
	hc.place.set("m2", func(m *fakeMember) { m.down = false })
	hc.head.waitState("cj", domain.JobRunning)
	if h := hc.hold("cj"); len(h.Members) != 1 || h.Members[0].Member != "m2" || !strings.Contains(h.Reason, "bottleneck unmeasured") {
		t.Errorf("the hold: %+v", h)
	}
}

// place.machines is from 2 to the head and its members, for a cluster job only.
func TestClusterJobMachinesValidation(t *testing.T) {
	t.Parallel()
	hc := newHoldCluster(t)
	sub := func(place string) error {
		_, err := hc.head.svc.Submit(context.Background(), []byte(strings.Replace(hc.head.doc("x", `"baseline"`, 0, "fake"), `{"id"`, `{"place":`+place+`,"id"`, 1)))
		return err
	}
	j := hc.head.submit(strings.Replace(hc.head.doc("ok", `"baseline"`, 0, "fake"), `{"id"`, `{"place":{"cluster":true,"machines":3},"id"`, 1))
	if j.Spec.ClusterMachines != 3 || !j.Spec.ClusterJob {
		t.Errorf("spec: %+v", j.Spec)
	}
	for _, place := range []string{`{"cluster":true,"machines":4}`, `{"cluster":true,"machines":1}`, `{"cluster":true,"machines":"2"}`, `{"cluster":true,"machines":2.5}`} {
		if err := sub(place); err == nil || !strings.Contains(err.Error(), "place.machines: from 2 to 3 (the head and its 2 members)") {
			t.Errorf("%s: %v", place, err)
		}
	}
	if err := sub(`{"cluster":true,"nodes":2}`); err == nil {
		t.Error("an unknown key of a cluster place")
	}
}
