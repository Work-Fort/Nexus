package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"nexus/internal/domain"
)

// fakeMembers stands in for a head's members: each answers claims from its settings, takes or
// refuses admissions, and keeps the jobs placed on it, whose state a test sets.
type fakeMembers struct {
	mu     sync.Mutex
	m      map[string]*fakeMember
	admits []string // member:job, in order
}

type fakeMember struct {
	free        float64 // room in either pool
	slots, busy int     // build slots and those in use
	kept, down  bool
	refuse      string // the job is refused (422) with this
	race        bool   // the admission answers 409 although the claims fitted
	retries     int
	labels      map[string]string
	jobs        map[string]*domain.Job
	cancelled   []string
	claimsAsked int
}

func newFakeMembers(names ...string) *fakeMembers {
	f := &fakeMembers{m: map[string]*fakeMember{}}
	for _, n := range names {
		f.m[n] = &fakeMember{free: 40, slots: 2, retries: 1, jobs: map[string]*domain.Job{}}
	}
	return f
}

func (f *fakeMembers) set(name string, fn func(*fakeMember)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.m[name])
}

var errDown = errors.New("peer unreachable: connection refused")

func (f *fakeMembers) member(name string) (*fakeMember, error) {
	m := f.m[name]
	if m == nil || m.down {
		return nil, errDown
	}
	return m, nil
}

func (f *fakeMembers) MemberClaims(_ context.Context, name string, doc []byte) (domain.ClaimsView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return domain.ClaimsView{}, err
	}
	m.claimsAsked++
	if m.refuse != "" {
		return domain.ClaimsView{}, &domain.PeerRefusal{Status: 422, Message: m.refuse}
	}
	var d map[string]json.RawMessage
	_ = json.Unmarshal(doc, &d)
	job := &domain.JobClaim{Lane: domain.LaneMain, Pool: "models", GiB: 16}
	if _, ok := d["build"]; ok {
		job = &domain.JobClaim{Lane: domain.LaneBuild, Pool: "builds", GiB: 8, KeptWorkspace: m.kept, Retries: m.retries}
	}
	return domain.ClaimsView{Machine: name, Labels: m.labels, Memory: &domain.MemoryClaims{}, Models: &domain.PoolRoom{FreeGiB: m.free},
		Builds: &domain.PoolRoom{FreeGiB: m.free}, BuildSlots: m.slots, BuildsRunning: m.busy, Pending: map[string]int{}, Job: job}, nil
}

func (f *fakeMembers) Admit(_ context.Context, name string, req domain.AdmitRequest) (domain.Admitted, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return domain.Admitted{}, err
	}
	if m.race {
		return domain.Admitted{}, &domain.AdmitRefusal{Reason: "every build slot in use"}
	}
	var d struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(req.Job, &d)
	m.jobs[d.ID] = &domain.Job{ID: d.ID, State: domain.JobPending, Spec: domain.JobSpec{PlacedBy: &domain.PlacedBy{Head: req.Head, Job: req.HeadJob}}}
	f.admits = append(f.admits, name+":"+d.ID)
	return domain.Admitted{Machine: name, Job: d.ID, Reason: "fits"}, nil
}

func (f *fakeMembers) MemberJob(_ context.Context, name, id string) (*domain.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return nil, err
	}
	j, ok := m.jobs[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	c := *j
	return &c, nil
}

func (f *fakeMembers) Placed(_ context.Context, name, head string) ([]domain.PlacedJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return nil, err
	}
	var out []domain.PlacedJob
	for _, j := range m.jobs {
		if j.Spec.PlacedBy != nil && j.Spec.PlacedBy.Head == head {
			out = append(out, domain.PlacedJob{ID: j.ID, PlacedBy: *j.Spec.PlacedBy, State: j.State.String()})
		}
	}
	return out, nil
}

func (f *fakeMembers) CancelPlaced(_ context.Context, name, _, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return err
	}
	m.cancelled = append(m.cancelled, id)
	if j := m.jobs[id]; j != nil {
		j.State, j.Error = domain.JobCancelled, domain.CodeCancelled
	}
	return nil
}

func (f *fakeMembers) Labels(_ context.Context, name string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return nil, err
	}
	return m.labels, nil
}

// jobState sets the state of a job placed on a member.
func (f *fakeMembers) jobState(name, id string, s domain.JobState, code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j := f.m[name].jobs[id]; j != nil {
		j.State, j.Error = s, code
	}
}

func (f *fakeMembers) admitted() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.admits, " ")
}

// newHead is a head over fake members m1 and m2 (and any more named).
func newHead(t *testing.T, names ...string) (*env, *fakeMembers) {
	if len(names) == 0 {
		names = []string{"m1", "m2"}
	}
	e := newEnv(t)
	f := newFakeMembers(names...)
	e.cluster = f
	e.cfg.MachineName = "head"
	e.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterHead, Members: names, Poll: 30 * time.Millisecond}
	e.build()
	return e, f
}

const placedBuild = `{"id":"b","owner":"o","place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`

func cluster(e *env, id string) *domain.ClusterRun {
	return e.job(id).Run.Cluster
}

// Late binding: while no member can start the build (one has no free slot, the other not
// enough room) it stays in the head's queue and says why, and nothing is queued on a member;
// when a member has room it is placed there at once and runs.
func TestClusterPlacesOnlyWhereAJobStartsNow(t *testing.T) {
	e, f := newHead(t)
	f.set("m1", func(m *fakeMember) { m.busy = 2 })
	f.set("m2", func(m *fakeMember) { m.free = 4 })
	e.submit(placedBuild)
	j := e.job("b")
	eq(t, "lane", j.Spec.LaneName(), domain.LaneCluster)
	waited := false
	e.run(func() bool {
		if c := cluster(e, "b"); !waited && c != nil && strings.Contains(c.Waiting, "m1 (") && strings.Contains(c.Waiting, "every build slot in use") &&
			strings.Contains(c.Waiting, "m2 (4 GiB free in builds (claims 8)") {
			waited = true
			if f.admitted() != "" {
				t.Errorf("queued on a member that cannot start it: %s", f.admitted())
			}
			if h := holdOf(e, "b"); !strings.HasPrefix(h, "waiting for a member: ") {
				t.Errorf("hold: %q", h)
			}
			f.set("m2", func(m *fakeMember) { m.free = 30 })
		}
		return e.job("b").State == domain.JobRunning
	}, nil)
	if !waited {
		t.Fatal("the job never said why it waits")
	}
	c := cluster(e, "b")
	eq(t, "admitted", f.admitted(), "m2:b.p1")
	eq(t, "member", c.Member, "m2")
	eq(t, "member job", c.MemberJob, "b.p1")
	if !strings.Contains(c.Reason, "30 GiB free in builds") || c.Waiting != "" {
		t.Errorf("placement record: %+v", c)
	}
	// it runs, then ends done; the head says so, numbers only
	f.jobState("m2", "b.p1", domain.JobRunning, "")
	e.run(func() bool { return cluster(e, "b").MemberState == "running" }, nil)
	f.jobState("m2", "b.p1", domain.JobDone, "")
	e.run(e.is("b", domain.JobDone), nil)
	found := false
	for _, n := range e.note.all() {
		if n.Title == "nexus job done b" {
			found = n.Body["member"] == "m2" && n.Body["member_job"] == "b.p1"
		}
	}
	if !found {
		t.Errorf("no done notice from the head: %v", e.note.titles())
	}
}

func holdOf(e *env, id string) string {
	jobs, _, _ := e.svc.List(context.Background(), domain.JobFilter{})
	for _, j := range jobs {
		if j.ID == id {
			return j.Hold
		}
	}
	return ""
}

// The most room wins, a kept workspace of the build first; a member whose admission is taken
// meanwhile (409) is passed for the next.
func TestClusterBestFitAffinityAndRace(t *testing.T) {
	e, f := newHead(t, "m1", "m2", "m3")
	f.set("m1", func(m *fakeMember) { m.free = 20 })
	f.set("m2", func(m *fakeMember) { m.free = 40 })
	f.set("m3", func(m *fakeMember) { m.free = 30 })
	e.submit(placedBuild)
	e.run(e.is("b", domain.JobRunning), nil)
	eq(t, "best fit", cluster(e, "b").Member, "m2")

	f.set("m1", func(m *fakeMember) { m.kept = true })
	e.submit(strings.Replace(placedBuild, `"id":"b"`, `"id":"k"`, 1))
	e.run(e.is("k", domain.JobRunning), nil)
	eq(t, "kept workspace", cluster(e, "k").Member, "m1")

	f.set("m1", func(m *fakeMember) { m.kept = false })
	f.set("m2", func(m *fakeMember) { m.race = true })
	e.submit(strings.Replace(placedBuild, `"id":"b"`, `"id":"r"`, 1))
	e.run(e.is("r", domain.JobRunning), nil)
	eq(t, "after a 409", cluster(e, "r").Member, "m3")
	if !strings.Contains(f.admitted(), "m3:r.p1") || strings.Contains(f.admitted(), "m2:r.p1") {
		t.Errorf("admissions: %s", f.admitted())
	}
}

// A placed job's member that stops answering: after three polls the job is unknown; when the
// member answers again its state is adopted. A member that no longer has the job is lost.
func TestClusterMemberLossAndAdoption(t *testing.T) {
	e, f := newHead(t, "m1")
	f.set("m1", func(m *fakeMember) { m.retries = 0 }) // so that a lost job ends it
	e.submit(placedBuild)
	e.run(e.is("b", domain.JobRunning), nil)
	f.set("m1", func(m *fakeMember) { m.down = true })
	e.run(func() bool { return cluster(e, "b").Unknown }, nil)
	if c := cluster(e, "b"); c.Misses < 3 || e.job("b").State != domain.JobRunning {
		t.Errorf("unknown: %+v %v", c, e.job("b").State)
	}
	f.jobState("m1", "b.p1", domain.JobRunning, "")
	f.set("m1", func(m *fakeMember) { m.down = false })
	e.run(func() bool { c := cluster(e, "b"); return !c.Unknown && c.MemberState == "running" }, nil)
	f.set("m1", func(m *fakeMember) { delete(m.jobs, "b.p1") })
	e.run(e.is("b", domain.JobFailed), nil)
	eq(t, "lost", e.job("b").Error, domain.CodeMemberLost)
}

// A build that failed for its member's sake is placed again (on another member when one can
// take it) up to its profile's retries; one that failed for its own code is not, and a model
// job never is.
func TestClusterRetriesBuildsNotModelJobs(t *testing.T) {
	e, f := newHead(t)
	f.set("m2", func(m *fakeMember) { m.free = 10 })
	e.submit(placedBuild)
	e.run(e.is("b", domain.JobRunning), nil)
	eq(t, "first", cluster(e, "b").Member, "m1")
	f.jobState("m1", "b.p1", domain.JobFailed, domain.CodeNotResumable)
	e.run(func() bool { c := cluster(e, "b"); return c.MemberJob == "b.p2" }, nil)
	c := cluster(e, "b")
	eq(t, "placed again on the other member", c.Member, "m2")
	if len(c.History) != 1 || c.History[0].Member != "m1" || c.History[0].Error != domain.CodeNotResumable || c.Placements != 2 {
		t.Errorf("history: %+v", c)
	}
	f.jobState("m2", "b.p2", domain.JobFailed, domain.CodeNotResumable)
	e.run(e.is("b", domain.JobFailed), nil)
	eq(t, "retries spent", e.job("b").Error, domain.CodeNotResumable)

	e.submit(strings.Replace(placedBuild, `"id":"b"`, `"id":"own"`, 1))
	e.run(e.is("own", domain.JobRunning), nil)
	f.jobState(cluster(e, "own").Member, "own.p1", domain.JobFailed, domain.CodeStepFailed)
	e.run(e.is("own", domain.JobFailed), nil)
	eq(t, "its own failure is not placed again", cluster(e, "own").Placements, 1)

	e.submit(`{"id":"model","owner":"o","place":{},"steps":[{"tool":"fake","args":["exp1"]}]}`)
	e.run(e.is("model", domain.JobRunning), nil)
	f.jobState(cluster(e, "model").Member, "model.p1", domain.JobFailed, domain.CodeNotResumable)
	e.run(e.is("model", domain.JobFailed), nil)
	eq(t, "a model job is not placed again", cluster(e, "model").Placements, 1)
}

// At its start a head finds a placement it did not record (it stopped between the member's
// answer and its record) and adopts it instead of placing the job again.
func TestClusterReconcilesAtStart(t *testing.T) {
	e, f := newHead(t)
	f.set("m1", func(m *fakeMember) { m.free = 0 })
	f.set("m2", func(m *fakeMember) { m.free = 0 })
	e.submit(placedBuild)
	if _, err := f.Admit(context.Background(), "m1", domain.AdmitRequest{Head: "head", HeadJob: "b", Job: json.RawMessage(`{"id":"b.p1"}`)}); err != nil {
		t.Fatal(err)
	}
	e.build() // the head starts again
	e.run(e.is("b", domain.JobRunning), nil)
	c := cluster(e, "b")
	if c.Member != "m1" || c.MemberJob != "b.p1" || !strings.Contains(c.Reason, "when the head started") || f.admitted() != "m1:b.p1" {
		t.Errorf("adopted: %+v; admissions %s", c, f.admitted())
	}
}

// A job no member can take is refused at submit with the members' reasons; a selector limits
// the members; a cancel of a placed job reaches its member and the head mirrors it.
func TestClusterSubmitSelectorAndCancel(t *testing.T) {
	e, f := newHead(t)
	f.set("m1", func(m *fakeMember) { m.refuse = "build: no profile app" })
	f.set("m2", func(m *fakeMember) { m.refuse = "build: no profile app" })
	if _, err := e.svc.Submit(context.Background(), []byte(placedBuild)); err == nil || !strings.Contains(err.Error(), "every member refuses the job") || !strings.Contains(err.Error(), "m1: build: no profile app") {
		t.Errorf("refused by all: %v", err)
	}
	f.set("m1", func(m *fakeMember) { m.refuse = ""; m.labels = map[string]string{"role": "builder"} })
	f.set("m2", func(m *fakeMember) { m.refuse = ""; m.free = 90 })
	if _, err := e.svc.Submit(context.Background(), []byte(strings.Replace(placedBuild, `"place":{}`, `"place":{"selector":"role=nothing"}`, 1))); err == nil || !strings.Contains(err.Error(), "no member of cluster.members matches") {
		t.Errorf("a selector that matches no member: %v", err)
	}
	e.submit(strings.Replace(placedBuild, `"place":{}`, `"place":{"selector":"role=builder"}`, 1))
	e.run(e.is("b", domain.JobRunning), nil)
	eq(t, "the selector's member, not the roomier one", cluster(e, "b").Member, "m1")
	if _, err := e.svc.Cancel(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("b", domain.JobCancelled), nil)
	f.mu.Lock()
	cancelled := strings.Join(f.m["m1"].cancelled, " ")
	f.mu.Unlock()
	if !strings.HasPrefix(cancelled, "b.p1") {
		t.Errorf("the member's cancels: %q", cancelled)
	}
}
