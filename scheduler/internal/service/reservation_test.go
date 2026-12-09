package service_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// endCounter counts the ends of reservations, as the metric does.
type endCounter struct {
	domain.NoRecorder
	mu   sync.Mutex
	ends []string
}

func (c *endCounter) Reservation(end string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ends = append(c.ends, end)
}

func (c *endCounter) got() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.ends, " ")
}

// resEnv is a queue with a clock the test moves and a counter of reservation ends.
func resEnv(t *testing.T) (*env, *stallClock, *endCounter) {
	t.Helper()
	e := newEnv(t)
	clk := &stallClock{t: time.Now()}
	rec := &endCounter{}
	e.cfg.Now = clk.Now
	e.rec = rec
	e.build()
	return e, clk, rec
}

// addAs queues a main-lane job of the owner; bgAs a background one.
func (e *env) addAs(owner, id string, prio int, extra ...string) {
	e.t.Helper()
	e.submit(strings.Replace(e.doc(id, base, prio, "fake", extra...), `"owner":"tester"`, `"owner":"`+owner+`"`, 1))
}

func (e *env) bgAs(owner, id string) {
	e.t.Helper()
	e.submit(strings.Replace(e.bg(id, 0), `"owner":"tester"`, `"owner":"`+owner+`"`, 1))
}

// window runs the runner for d and stops it.
func (e *env) window(d time.Duration) {
	e.t.Helper()
	end := time.Now().Add(d)
	e.run(func() bool { return time.Now().After(end) }, nil)
}

func (e *env) reserve(owner string, minutes int, opt func(*service.ReserveRequest)) *domain.Reservation {
	e.t.Helper()
	req := service.ReserveRequest{Owner: owner, Minutes: minutes}
	if opt != nil {
		opt(&req)
	}
	r, err := e.svc.Reserve(context.Background(), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) reservation() *domain.Reservation {
	e.t.Helper()
	r, err := e.svc.Reservation(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func intp(n int) *int { return &n }

func (e *env) ran() []string {
	b, _ := os.ReadFile(e.marker)
	return strings.Fields(string(b))
}

// While the main lane is reserved for alice, bob's jobs stay pending and alice's jobs run in
// their usual priority order, whatever the order of submit.
func TestReservationOthersWaitAndTheOwnerRunsInOrder(t *testing.T) {
	t.Parallel()
	e, _, _ := resEnv(t)
	e.addAs("bob", "b-high", 9)
	e.addAs("alice", "a-low", 1)
	time.Sleep(2 * time.Millisecond)
	e.addAs("alice", "a-high", 5)
	r := e.reserve("alice", 60, nil)
	eq(t, "grace default", r.GraceMinutes, 5)
	eq(t, "started", r.FirstJobStarted, false)
	e.run(func() bool { return e.job("a-low").State == domain.JobDone }, nil)
	eq(t, "run order", strings.Join(e.ran(), " "), "a-high a-low")
	eq(t, "bob's job", e.job("b-high").State, domain.JobPending)
	q, err := e.svc.Queue(context.Background())
	if err != nil || q.Reservation == nil || q.Reservation.Owner != "alice" || !q.Reservation.FirstJobStarted {
		t.Fatalf("queue reservation: %+v (%v)", q.Reservation, err)
	}
	if !strings.Contains(strings.Join(e.note.titles(), "|"), "nexus reservation for alice created") {
		t.Errorf("no post for the new reservation: %v", e.note.titles())
	}
}

// A job that is running when the reservation is made is not touched, and counts as the
// owner's first job when it is the owner's.
func TestReservationLeavesARunningJobAlone(t *testing.T) {
	t.Parallel()
	e, _, _ := resEnv(t)
	e.addAs("bob", "b1", 0, "--spans", "4", "--sleep", "0.3")
	e.run(func() bool { return e.job("b1").State == domain.JobDone }, func() {
		e.reserve("alice", 30, nil)
	})
	eq(t, "bob's running job", e.job("b1").State, domain.JobDone)
	eq(t, "started", e.reservation().FirstJobStarted, false)
}

// Grace: it does not run before the owner's first job has started; then it ends once the
// owner has had no job running, pending or paused for the grace period. A new job during
// the grace period keeps the reservation.
func TestReservationGrace(t *testing.T) {
	t.Parallel()
	e, clk, rec := resEnv(t)
	e.reserve("alice", 600, func(r *service.ReserveRequest) { r.GraceMinutes = intp(10) })
	clk.Add(300 * time.Minute) // far past the grace, but alice has not started
	if r := e.reservation(); r == nil || r.GraceEndsAt != nil {
		t.Fatalf("grace ran before the first job: %+v", r)
	}
	e.addAs("alice", "a1", 0)
	e.runAll()
	r := e.reservation()
	if r == nil || !r.FirstJobStarted || r.GraceEndsAt == nil {
		t.Fatalf("after the first job: %+v", r)
	}
	clk.Add(9 * time.Minute)
	if e.reservation() == nil {
		t.Fatal("ended before the grace period")
	}
	e.addAs("alice", "a2", 0) // a new job in the grace period
	if r := e.reservation(); r == nil || r.GraceEndsAt != nil {
		t.Fatalf("a job pending did not stop the grace: %+v", r)
	}
	clk.Add(30 * time.Minute) // a2 waits (the runner is not running): still in force
	if e.reservation() == nil {
		t.Fatal("ended while the owner has a pending job")
	}
	e.runAll()
	if e.reservation() == nil {
		t.Fatal("ended at once; the grace starts when the last job is gone")
	}
	clk.Add(11 * time.Minute)
	if e.reservation() != nil {
		t.Fatal("still in force after the grace period")
	}
	eq(t, "ends", rec.got(), "grace")
	if !strings.Contains(strings.Join(e.note.titles(), "|"), "nexus reservation for alice ended: grace") {
		t.Errorf("posts: %v", e.note.titles())
	}
}

// The minutes end it, with or without a job of the owner; without one the post says unused.
func TestReservationExpiryByMinutes(t *testing.T) {
	t.Parallel()
	e, clk, rec := resEnv(t)
	e.reserve("alice", 10, func(r *service.ReserveRequest) { r.GraceMinutes = intp(120) })
	e.addAs("alice", "a1", 0)
	e.runAll()
	clk.Add(11 * time.Minute)
	if e.reservation() != nil {
		t.Fatal("still in force after the minutes")
	}
	eq(t, "ends", rec.got(), "time")
	if e.noteTitled("nexus reservation for alice ended: time") == nil || e.noteTitled("nexus reservation for alice expired unused") != nil {
		t.Errorf("posts: %v", e.note.titles())
	}

	e.reserve("alice", 5, nil)
	clk.Add(6 * time.Minute)
	if e.reservation() != nil {
		t.Fatal("unused reservation still in force")
	}
	eq(t, "ends", rec.got(), "time unused")
	n := e.noteTitled("nexus reservation for alice expired unused")
	if n == nil {
		t.Fatalf("no unused post: %v", e.note.titles())
	}
	eq(t, "unused topic", n.Topic, e.cfg.Policy.DefaultTopic)
}

// A cancel ends it at once and the other owner's job starts.
func TestReservationCancel(t *testing.T) {
	t.Parallel()
	e, _, rec := resEnv(t)
	ctx := context.Background()
	e.reserve("alice", 60, nil)
	e.addAs("bob", "b1", 0)
	e.window(500 * time.Millisecond)
	eq(t, "bob waits", e.job("b1").State, domain.JobPending)
	if _, err := e.svc.Unreserve(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "ends", rec.got(), "cancelled")
	e.runAll()
	eq(t, "bob ran", e.job("b1").State, domain.JobDone)
	if e.noteTitled("nexus reservation for alice ended: cancelled") == nil {
		t.Errorf("posts: %v", e.note.titles())
	}
	if _, err := e.svc.Unreserve(ctx); !errors.Is(err, domain.ErrNoReservation) {
		t.Errorf("cancel with none: %v", err)
	}
}

// hold_background keeps other owners' background jobs waiting; without it the lane is free.
func TestReservationHoldBackground(t *testing.T) {
	t.Parallel()
	for _, hold := range []bool{false, true} {
		e, _, _ := resEnv(t)
		e.reserve("alice", 60, func(r *service.ReserveRequest) { r.HoldBackground = hold })
		e.bgAs("bob", "bg-bob")
		e.bgAs("alice", "bg-alice")
		e.run(func() bool { return e.job("bg-alice").State == domain.JobDone }, nil)
		if hold {
			e.window(400 * time.Millisecond)
			eq(t, "bob's background job, held", e.job("bg-bob").State, domain.JobPending)
			if _, err := e.svc.Unreserve(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		e.run(func() bool { return e.job("bg-bob").State == domain.JobDone }, nil)
	}
}

// The reservation is in the store: a new service sees it, and one that ran out while the
// daemon was down ends at startup, with its post.
func TestReservationSurvivesARestart(t *testing.T) {
	t.Parallel()
	e, clk, rec := resEnv(t)
	e.reserve("alice", 30, func(r *service.ReserveRequest) { r.Note = "batch"; r.HoldBackground = true })
	e.build()
	r := e.reservation()
	if r == nil || r.Owner != "alice" || r.Note != "batch" || !r.HoldBackground {
		t.Fatalf("after a restart: %+v", r)
	}
	e.addAs("bob", "b1", 0)
	e.window(300 * time.Millisecond)
	eq(t, "bob waits after the restart", e.job("b1").State, domain.JobPending)

	clk.Add(45 * time.Minute) // the daemon is down meanwhile
	e.build()
	e.window(300 * time.Millisecond) // startup ends it
	eq(t, "ends", rec.got(), "unused")
	if e.noteTitled("nexus reservation for alice expired unused") == nil {
		t.Errorf("posts: %v", e.note.titles())
	}
	e.runAll()
	eq(t, "bob ran", e.job("b1").State, domain.JobDone)
}

func TestReservationRefusals(t *testing.T) {
	t.Parallel()
	e, _, _ := resEnv(t)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		req  service.ReserveRequest
		want error
	}{
		{"empty owner", service.ReserveRequest{Minutes: 5}, domain.ErrReservationOwner},
		{"bad owner", service.ReserveRequest{Owner: "a b", Minutes: 5}, domain.ErrReservationOwner},
		{"no minutes", service.ReserveRequest{Owner: "alice"}, domain.ErrReservationMinutes},
		{"too many minutes", service.ReserveRequest{Owner: "alice", Minutes: 1441}, domain.ErrReservationMinutes},
		{"negative grace", service.ReserveRequest{Owner: "alice", Minutes: 5, GraceMinutes: intp(-1)}, domain.ErrReservationGrace},
		{"grace too long", service.ReserveRequest{Owner: "alice", Minutes: 5, GraceMinutes: intp(121)}, domain.ErrReservationGrace},
		{"note too long", service.ReserveRequest{Owner: "alice", Minutes: 5, Note: strings.Repeat("x", 201)}, domain.ErrReservationNote},
	} {
		if _, err := e.svc.Reserve(ctx, c.req); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if e.reservation() != nil {
		t.Error("a refused request made a reservation")
	}
	if _, err := service.ParseReserve([]byte(`{"owner":"alice","minutes":5,"hours":2}`)); !errors.Is(err, domain.ErrReservationField) {
		t.Errorf("unknown field: %v", err)
	}
	if _, err := service.ParseReserve([]byte(`{"owner":"alice","minutes":"soon"}`)); !errors.Is(err, domain.ErrReservationMinutes) {
		t.Errorf("minutes as text: %v", err)
	}
	e.reserve("alice", 5, nil)
	_, err := e.svc.Reserve(ctx, service.ReserveRequest{Owner: "bob", Minutes: 5})
	if !errors.Is(err, domain.ErrReservationActive) || !strings.Contains(err.Error(), "alice") {
		t.Errorf("a second reservation: %v", err)
	}
}

// A paused or halted queue stays so: the reservation only changes which job starts next.
func TestReservationHaltAndPauseStillWin(t *testing.T) {
	t.Parallel()
	e, _, _ := resEnv(t)
	ctx := context.Background()
	e.reserve("alice", 60, nil)
	e.addAs("alice", "a1", 0)
	if err := e.svc.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	e.window(400 * time.Millisecond)
	eq(t, "paused", e.job("a1").State, domain.JobPending)
	if err := e.store.DeleteSetting(ctx, "paused"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetSetting(ctx, "halted", "foreign_unit"); err != nil {
		t.Fatal(err)
	}
	e.window(400 * time.Millisecond)
	eq(t, "halted", e.job("a1").State, domain.JobPending)
	if err := e.store.DeleteSetting(ctx, "halted"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("a1", domain.JobDone), nil)
}

func TestSummaryCarriesTheEngineStop(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"", "clean", "stopped", "forced", "failed"} {
		j := &domain.Job{ID: "x", Run: domain.RunRecord{EngineStop: how}}
		eq(t, "engine_stop "+how, service.Summarize(j).EngineStop, how)
	}
}

func TestSummaryCarriesTheErrorDetail(t *testing.T) {
	t.Parallel()
	j := &domain.Job{ID: "x", Error: "step_timeout", Run: domain.RunRecord{ErrorDetail: "step time limit 1 min reached"}}
	eq(t, "detail", service.Summarize(j).ErrorDetail, "step time limit 1 min reached")
}
