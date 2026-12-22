package service

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// startsAfterRead is a store whose first read of the jobs is followed by the cluster job
// starting (pending to installing), as the main lane can start it while the cluster loop looks.
type startsAfterRead struct {
	domain.Store
	t     *testing.T
	id    string
	fired bool
}

func (s *startsAfterRead) start(ctx context.Context) {
	if s.fired {
		return
	}
	s.fired = true
	if err := s.Store.SetJobState(ctx, s.id, domain.JobInstalling); err != nil {
		s.t.Fatal(err)
	}
}

func (s *startsAfterRead) ListJobs(ctx context.Context, f domain.JobFilter) ([]*domain.Job, int, error) {
	jobs, n, err := s.Store.ListJobs(ctx, f)
	s.start(ctx)
	return jobs, n, err
}

func (s *startsAfterRead) PendingInOrder(ctx context.Context, lane, key string) ([]*domain.Job, error) {
	jobs, err := s.Store.PendingInOrder(ctx, lane, key)
	s.start(ctx)
	return jobs, err
}

// A cluster job that starts while the head looks for it is still found: the gate never lifts
// between its pending and its active states, so nothing is placed on the members it holds.
func TestClusterJobNowSeesAJobThatStartsMeanwhile(t *testing.T) {
	t.Parallel()
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	for _, j := range []*domain.Job{
		{ID: "a", Owner: "o", Spec: domain.JobSpec{Lane: domain.LaneMain}},
		{ID: "cj", Owner: "o", Spec: domain.JobSpec{Lane: domain.LaneMain, ClusterJob: true}},
	} {
		if err := st.CreateJob(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	r := &Runner{store: &startsAfterRead{Store: st, t: t, id: "cj"}, head: &clusterHead{}}
	cj := r.clusterJobNow(ctx)
	if cj == nil || cj.ID != "cj" {
		t.Fatalf("the cluster job that started meanwhile was not seen: %+v (the gate lifts)", cj)
	}
	if cj = r.clusterJobNow(ctx); cj == nil || cj.ID != "cj" || cj.State != domain.JobInstalling {
		t.Fatalf("the started cluster job: %+v", cj)
	}
}
