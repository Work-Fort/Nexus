package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// arrivesAfterLooks is a store in which a cluster job's hold arrives right after the main lane's
// second look at its pending jobs (pendingLease's, then clusterHoldOf's), before the lane reads
// the queue's next job: the order a hold the head asks for meanwhile can take.
type arrivesAfterLooks struct {
	domain.Store
	t     *testing.T
	hold  *domain.Job
	looks int
}

func (s *arrivesAfterLooks) PendingInOrder(ctx context.Context, lane, key string) ([]*domain.Job, error) {
	jobs, err := s.Store.PendingInOrder(ctx, lane, key)
	if lane == domain.LaneMain {
		if s.looks++; s.looks == 2 {
			if err := s.Store.CreateJob(ctx, s.hold); err != nil {
				s.t.Fatal(err)
			}
		}
	}
	return jobs, err
}

// A hold that arrives while the main lane looks for its next job is not taken as an ordinary
// job while a build runs: it waits for the drain like any hold, and the lane takes nothing.
func TestHoldArrivingWhileTheLaneLooksWaitsForTheDrain(t *testing.T) {
	t.Parallel()
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	hold := &domain.Job{ID: "cj.h", Owner: "lease-head", State: domain.JobPending, SubmittedAt: time.Now().UTC(),
		Spec: domain.JobSpec{Lane: domain.LaneMain, Lease: &domain.LeaseSpec{Holder: "head/cj", Hold: true}}}
	bl := newBackgroundLane(domain.LaneBuild)
	bl.add(&domain.Job{ID: "b1", Owner: "agent"}, "") // a build runs: the hold must wait for it
	r := &Runner{
		store: &arrivesAfterLooks{Store: st, t: t, hold: hold},
		cfg:   Config{Policy: &domain.Policy{Cluster: &domain.ClusterSettings{Role: domain.ClusterMember}}},
		bl:    bl, changes: newChanges(),
	}
	j, err := r.nextAllowed(ctx, domain.LaneMain, "", nil)
	if err == nil {
		t.Fatalf("the main lane took %s while build b1 runs (the hold skipped the drain)", j.ID)
	}
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	// once the build is over the hold is taken, through the rules of leases
	bl.remove("b1")
	if j, err = r.nextAllowed(ctx, domain.LaneMain, "", nil); err != nil || j.ID != "cj.h" {
		t.Fatalf("after the drain: %v %v", j, err)
	}
}
