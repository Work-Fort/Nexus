package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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
	pending     int      // jobs pending in the job's lane there
	aged        []string // the admissions asked as aged
	// lost: the admission takes the job but its answer is lost (and the member goes down when
	// lostDown); fail: the admission's answer is lost and it took nothing
	lost, lostDown, fail bool
	labels               map[string]string
	jobs                 map[string]*domain.Job
	executions           map[string][]*domain.ExecutionAttempt
	cancelled            []string
	claimsAsked          int
	// stall, when set, holds every ask for its placed jobs after the first one that finds the
	// member down until it is closed, so the head's answer to that first miss can be seen
	stall    chan struct{}
	downAsks int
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
		Builds: &domain.PoolRoom{FreeGiB: m.free}, BuildSlots: m.slots, BuildsRunning: m.busy, Pending: map[string]int{job.Lane: m.pending}, Job: job}, nil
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
	if m.fail {
		return domain.Admitted{}, errors.New("read: connection reset by peer")
	}
	var d struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(req.Job, &d)
	if req.Aged {
		m.aged = append(m.aged, d.ID)
	}
	m.jobs[d.ID] = &domain.Job{ID: d.ID, State: domain.JobPending, Spec: domain.JobSpec{PlacedBy: &domain.PlacedBy{Head: req.Head, Job: req.HeadJob}}}
	f.admits = append(f.admits, name+":"+d.ID)
	if m.lost {
		m.lost, m.down = false, m.lostDown
		return domain.Admitted{}, context.DeadlineExceeded
	}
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

// MemberExecutions answers for a member's job with one finished execution of it.
func (f *fakeMembers) MemberExecutions(_ context.Context, name, id string) ([]*domain.ExecutionAttempt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		return nil, err
	}
	return m.executions[id], nil
}

func (f *fakeMembers) Placed(ctx context.Context, name, head string) ([]domain.PlacedJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.member(name)
	if err != nil {
		if fm := f.m[name]; fm != nil && fm.stall != nil {
			if fm.downAsks++; fm.downAsks > 1 {
				stall := fm.stall
				f.mu.Unlock()
				select {
				case <-stall:
				case <-ctx.Done():
				}
				f.mu.Lock()
			}
		}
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// A job submitted while no member answers is taken and waits; once the members answer and every
// one refuses it, it fails with invalid_job and their reasons rather than waiting for ever. A
// job one member still takes waits with the other's refusal in its hold text, and fails once
// that member refuses it too (its profile removed, say). A member that does not answer has no
// say.
func TestClusterJobEveryMemberRefusesFails(t *testing.T) {
	t.Parallel()
	e, f := newHead(t)
	f.set("m1", func(m *fakeMember) { m.down = true })
	f.set("m2", func(m *fakeMember) { m.down = true })
	e.submit(placedBuild) // nobody answers: taken
	if c := cluster(e, "b"); e.job("b").State != domain.JobPending || (c != nil && c.Member != "") {
		t.Fatalf("taken unplaced: %v %+v", e.job("b").State, c)
	}
	f.set("m1", func(m *fakeMember) { m.down = false; m.refuse = "build.profile: no profile app here" })
	f.set("m2", func(m *fakeMember) { m.down = false; m.refuse = "build.profile: no profile app here" })
	e.run(e.is("b", domain.JobFailed), nil)
	j := e.job("b")
	eq(t, "code", j.Error, domain.CodeInvalidJob)
	if !strings.Contains(j.Run.ErrorDetail, "every member that answers refuses the job: m1: build.profile: no profile app here; m2: ") {
		t.Errorf("detail: %q", j.Run.ErrorDetail)
	}

	// one member takes it but is busy, the other refuses: it waits and says so
	f.set("m1", func(m *fakeMember) { m.refuse = ""; m.busy = 2 })
	e.submit(strings.Replace(placedBuild, `"id":"b"`, `"id":"c"`, 1))
	e.run(func() bool {
		h := holdOf(e, "c")
		return strings.Contains(h, "m2 (refuses the job: ") && strings.Contains(h, "m1 (")
	}, nil)
	eq(t, "waits", e.job("c").State, domain.JobPending)
	f.set("m1", func(m *fakeMember) { m.refuse = "build.profile: no profile app here" })
	e.run(e.is("c", domain.JobFailed), nil)
	eq(t, "code", e.job("c").Error, domain.CodeInvalidJob)

	// m2 down, m1 refusing: every member that answers refuses
	f.set("m2", func(m *fakeMember) { m.down = true })
	f.set("m1", func(m *fakeMember) { m.refuse = "" })
	e.submit(strings.Replace(placedBuild, `"id":"b"`, `"id":"d"`, 1))
	f.set("m1", func(m *fakeMember) { m.refuse = "build.profile: no profile app here" })
	e.run(e.is("d", domain.JobFailed), nil)
	if d := e.job("d").Run.ErrorDetail; !strings.Contains(d, "m1: ") || strings.Contains(d, "m2") {
		t.Errorf("only the answering member's reason: %q", d)
	}
	if f.admitted() != "" {
		t.Errorf("admitted: %s", f.admitted())
	}
}

// No starvation: a member whose lane always has pending jobs (direct submissions) never takes a
// job strictly; once the job has waited cluster.aged_min it is admitted there as aged, to queue
// in the member's order, provided its claim fits.
func TestClusterAgedJobQueuesBehindAMembersLane(t *testing.T) {
	t.Parallel()
	e, f := newHead(t, "m1")
	var shift atomic.Int64
	e.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }
	e.cfg.Policy.Cluster.AgedAfter = 10 * time.Minute
	e.build()
	f.set("m1", func(m *fakeMember) { m.pending = 3 })
	e.submit(placedBuild)
	e.run(func() bool {
		c := cluster(e, "b")
		return c != nil && strings.Contains(c.Waiting, "jobs wait in its build lane")
	}, nil)
	if f.admitted() != "" {
		t.Fatalf("placed before it aged: %s", f.admitted())
	}
	shift.Store(int64(11 * time.Minute))
	e.run(e.is("b", domain.JobRunning), nil)
	if c := cluster(e, "b"); !strings.Contains(c.Reason, "waited long: it queues there in the member's order") {
		t.Errorf("reason: %q", c.Reason)
	}
	f.mu.Lock()
	aged := strings.Join(f.m["m1"].aged, " ")
	f.mu.Unlock()
	eq(t, "asked as aged", aged, "b.p1")

	// aged or not, the claim must fit
	f.set("m1", func(m *fakeMember) { m.free = 2 })
	e.submit(strings.Replace(placedBuild, `"id":"b"`, `"id":"big"`, 1))
	e.run(func() bool { c := cluster(e, "big"); return c != nil && strings.Contains(c.Waiting, "not enough room") }, nil)
	if strings.Contains(f.admitted(), "big") {
		t.Errorf("an aged job without room was placed: %s", f.admitted())
	}
}

// An admission whose answer is lost: the head asks that member whether it took the job before
// it offers the job to another. Taken, it is adopted; not taken, the next member gets it; with
// the member not answering the job waits, then after three unanswered asks it is placed
// elsewhere under a new member job id and the first admission, once its member answers, is
// cancelled there.
func TestClusterLostAdmissionAnswer(t *testing.T) {
	t.Parallel()
	e, f := newHead(t)
	f.set("m2", func(m *fakeMember) { m.free = 30 })
	f.set("m1", func(m *fakeMember) { m.lost = true })
	e.submit(placedBuild)
	e.run(e.is("b", domain.JobRunning), nil)
	c := cluster(e, "b")
	if c.Member != "m1" || c.MemberJob != "b.p1" || !strings.Contains(c.Reason, "answer was lost; found on m1") || f.admitted() != "m1:b.p1" {
		t.Errorf("adopted: %+v; admissions %s", c, f.admitted())
	}

	// not taken: the next member
	e2, f2 := newHead(t)
	f2.set("m2", func(m *fakeMember) { m.free = 30 })
	f2.set("m1", func(m *fakeMember) { m.fail = true })
	e2.submit(placedBuild)
	e2.run(e2.is("b", domain.JobRunning), nil)
	eq(t, "the next member", cluster(e2, "b").Member, "m2")
	eq(t, "admissions", f2.admitted(), "m2:b.p1")

	// taken, then the member stops answering: the job waits, then goes elsewhere
	e3, f3 := newHead(t)
	f3.set("m2", func(m *fakeMember) { m.free = 30 })
	// m1's second ask is held until the wait is seen: the wait lasts only a few polls, which a
	// loaded machine can let pass between two looks
	stall := make(chan struct{})
	f3.set("m1", func(m *fakeMember) { m.lost, m.lostDown, m.stall = true, true, stall })
	e3.submit(placedBuild)
	sawWait := false
	e3.run(func() bool {
		if !sawWait && strings.Contains(holdOf(e3, "b"), "m1 may have taken it (its answer was lost) and does not answer") {
			sawWait = true
			close(stall)
		}
		// the admissions first, then the job: if m1's admission is still uncertain now, it was
		// when the admissions were read (the hold text can trail the head giving m1 up)
		adm := f3.admitted()
		if j := e3.job("b"); j.Run.Cluster != nil && j.Run.Cluster.Uncertain != nil && strings.Contains(adm, "m2:") {
			t.Errorf("offered to another member while m1 may hold it: %s", adm)
		}
		return e3.job("b").State == domain.JobRunning
	}, nil)
	if !sawWait {
		t.Error("the job never said it waits for m1")
	}
	c = cluster(e3, "b")
	if c.Member != "m2" || c.MemberJob != "b.p2" || c.Lost != 1 || len(c.Orphans) != 1 || c.Orphans[0].MemberJob != "b.p1" {
		t.Errorf("placed elsewhere: %+v; admissions %s", c, f3.admitted())
	}
	eq(t, "admissions", f3.admitted(), "m1:b.p1 m2:b.p2")
	f3.set("m1", func(m *fakeMember) { m.down = false })
	e3.run(func() bool { return len(cluster(e3, "b").Orphans) == 0 }, nil)
	f3.mu.Lock()
	cancelled := strings.Join(f3.m["m1"].cancelled, " ")
	f3.mu.Unlock()
	eq(t, "the orphan cancelled on m1", cancelled, "b.p1")
}

func TestDynamicHeadAutoFollowsRaftLeadership(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := newFakeMembers("m1")
	e.cluster = f
	e.cfg.MachineName = "head"
	e.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterAuto, Members: []string{"m1"}, Poll: 25 * time.Millisecond}
	e.build()

	f.set("m1", func(m *fakeMember) { m.free = 30 })
	e.submit(placedBuild)

	// Start runner without activating Raft leadership; nothing should be placed while standby.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		e.runner.Run(ctx)
	}()
	// wait (bounded) for the standby head's first poll of m1 instead of a fixed sleep: by then
	// it has had its chance to place, and must not have
	var q *domain.QueueState
	var err error
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		q, err = e.svc.Queue(ctx)
		if err != nil {
			t.Fatalf("Queue while standby: %v", err)
		}
		if (q.Cluster != nil && len(q.Cluster.Members) == 1 && q.Cluster.Members[0].Up) || time.Now().After(deadline) {
			break
		}
	}
	if got := f.admitted(); got != "" {
		t.Fatalf("standby auto-head placed job before leadership: %q", got)
	}
	if q.Cluster == nil || len(q.Cluster.Members) != 1 || q.Cluster.Members[0].Name != "m1" || !q.Cluster.Members[0].Up {
		t.Fatalf("expected standby auto-head to poll m1 up=true, got %+v", q.Cluster)
	}

	// Acquire Raft leadership: dynamic head activates and places the queued build. The wait is
	// the package's usual one (waitFor, 15 s) rather than a 3 s one of its own: it returns as
	// soon as the job runs (about 160 ms in a full -race run of this package on 7 CPUs), and
	// only bounds a failure. The head's path has no network or process start, but each of its
	// steps goes through the runner's single SQLite connection, shared with the lanes' idle
	// polls, the ledger, the cluster loop and this test's reads, and the pure-Go driver is many
	// times slower under -race; 3 s was the shortest such cap in the package and the one that
	// timed out in a full -race run.
	e.svc.OnRaftLeadershipChange(true)
	waitFor(t, "the dynamic head to place the job after OnRaftLeadershipChange(true)", func() bool {
		return e.job("b").State == domain.JobRunning
	})
	cancel()
	<-stopped
}
