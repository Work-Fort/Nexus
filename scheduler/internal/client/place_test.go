package client

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// view is a machine's claims answer for a job of lane (pool from the lane) claiming gib.
func view(lane string, gib, models, builds float64, mods ...func(*domain.ClaimsView)) *domain.ClaimsView {
	pool := map[string]string{domain.LaneMain: "models", domain.LaneBuild: "builds"}[lane]
	v := &domain.ClaimsView{Memory: &domain.MemoryClaims{}, Models: &domain.PoolRoom{FreeGiB: models}, Builds: &domain.PoolRoom{FreeGiB: builds},
		BuildSlots: 2, Pending: map[string]int{}, Job: &domain.JobClaim{Lane: lane, Pool: pool, GiB: gib}}
	for _, m := range mods {
		m(v)
	}
	return v
}

func pending(n int) func(*domain.ClaimsView) {
	return func(v *domain.ClaimsView) { v.Pending[v.Job.Lane] = n }
}

// What Choose picks: the most room in the job's pool where it fits now, then the fewest
// pending jobs in its lane, then the list's order; a build needs a free slot and no quiet job
// holding builds; a paused or halted queue, a machine that does not answer or refuses the
// job, and one without a memory block (room unknown) come after those where it fits.
func TestChoose(t *testing.T) {
	b, m := domain.LaneBuild, domain.LaneMain
	down := errors.New("connection refused")
	refused := &APIError{Status: 422, Detail: "invalid job", Problems: []string{"build: no profile app"}}
	cases := []struct {
		name  string
		views []*domain.ClaimsView
		errs  []error
		want  string // the machine chosen, then "!" when it does not fit now
		words []string
	}{
		{"most room in the builds pool", []*domain.ClaimsView{view(b, 24, 100, 30), view(b, 24, 10, 40)}, nil, "m1",
			[]string{"placed on m1: 40 GiB free in builds (claims 24), 0 of 2 build slots in use"}},
		{"the models pool for a main job", []*domain.ClaimsView{view(m, 40, 50, 100), view(m, 40, 60, 0)}, nil, "m1",
			[]string{"60 GiB free in models (claims 40)", "0 pending in the main lane"}},
		{"a full machine with more room loses to one where it fits", []*domain.ClaimsView{
			view(b, 24, 0, 50, func(v *domain.ClaimsView) { v.BuildsRunning = 2 }), view(b, 24, 0, 30)}, nil, "m1", nil},
		{"a quiet job holds builds", []*domain.ClaimsView{
			view(b, 24, 0, 50, func(v *domain.ClaimsView) { v.QuietHold, v.BuildsHeld = true, "quiet job q1" }), view(b, 24, 0, 30)}, nil, "m1", nil},
		{"a paused queue", []*domain.ClaimsView{view(m, 8, 50, 0, func(v *domain.ClaimsView) { v.Paused = true }), view(m, 8, 20, 0)}, nil, "m1", nil},
		{"ties go to fewer pending", []*domain.ClaimsView{view(b, 8, 0, 30, pending(3)), view(b, 8, 0, 30, pending(1))}, nil, "m1", []string{"1 pending in the build lane"}},
		{"then to the list's order", []*domain.ClaimsView{view(b, 8, 0, 30), view(b, 8, 0, 30)}, nil, "m0", nil},
		{"unreachable and refusing machines are left out", []*domain.ClaimsView{nil, nil, view(b, 8, 0, 10)}, []error{down, refused}, "m2",
			[]string{"left out: m0 (down: connection refused); m1 (refuses the job: invalid job: build: no profile app)"}},
		{"nothing fits: the most room, and it waits", []*domain.ClaimsView{view(b, 64, 0, 20), view(b, 64, 0, 40)}, nil, "m1!",
			[]string{"nothing has room for it now; placed on m1: 40 GiB free in builds (claims 64)", "not enough room; it waits there"}},
		{"no memory block: after a fit, before a wait", []*domain.ClaimsView{
			view(m, 40, 10, 0), view(m, 16, 0, 0, func(v *domain.ClaimsView) { v.Memory, v.Models, v.Builds, v.Job.GiB = nil, nil, nil, 0 })}, nil, "m1",
			[]string{"no memory block, so its room is unknown"}},
		{"a background job by pending jobs alone", []*domain.ClaimsView{view(domain.LaneBackground, 0, 0, 0, pending(2)), view(domain.LaneBackground, 0, 0, 0, pending(0))}, nil, "m1", nil},
	}
	for _, c := range cases {
		var cands []Candidate
		for i, v := range c.views {
			cand := Candidate{Machine: Machine{Name: "m" + string(rune('0'+i))}, View: v}
			if i < len(c.errs) {
				cand.Err = c.errs[i]
			}
			cands = append(cands, cand)
		}
		p, err := Choose(cands)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := p.Machine.Name
		if !p.FitsNow {
			got += "!"
		}
		if got != c.want {
			t.Errorf("%s: chose %s, want %s (%s)", c.name, got, c.want, p.Message())
		}
		for _, w := range c.words {
			if !strings.Contains(p.Message(), w) {
				t.Errorf("%s: %q does not say %q", c.name, p.Message(), w)
			}
		}
	}
	if _, err := Choose([]Candidate{{Machine: Machine{Name: "gone"}, Err: down}}); err == nil || !strings.Contains(err.Error(), "gone (down: connection refused)") {
		t.Errorf("no machine at all: %v", err)
	}
}
