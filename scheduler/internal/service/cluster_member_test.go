package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// member makes the build env a cluster member.
func (be *buildEnv) member() {
	be.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterMember}
	be.build()
}

func (be *buildEnv) admit(id, headJob string) (*domain.Admitted, error) {
	doc := be.buildDoc(id, "main")
	return be.svc.AdmitPlacement(context.Background(), domain.AdmitRequest{Head: "head", HeadJob: headJob, Job: json.RawMessage(doc)})
}

// A member takes a placement only when it can start the job now, and holds its claim until it
// starts: a second admission sees the first one's claim (60 GiB usable, Gufo's 16, 24 per
// build: one fits), a third waits for a slot, a local pending build keeps placements out, the
// same placement asked again is answered again (under any member job id), and a machine without a cluster block takes none.
func TestMemberAdmission(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 24)
	be.cfg.Policy.Memory.ReservedGiB = 4
	if _, err := be.admit("x.p1", "x"); err == nil || !strings.Contains(err.Error(), "not in a cluster") {
		t.Fatalf("without a cluster block: %v", err)
	}
	be.member()
	a, err := be.admit("a.p1", "a")
	if err != nil || a.Job != "a.p1" || !strings.Contains(a.Reason, "44 GiB free in builds (claims 24)") {
		t.Fatalf("first admission: %+v %v", a, err)
	}
	j := be.job("a.p1")
	if j.Spec.PlacedBy == nil || j.Spec.PlacedBy.Head != "head" || j.Spec.PlacedBy.Job != "a" || j.State != domain.JobPending {
		t.Errorf("the admitted job: %+v %v", j.Spec.PlacedBy, j.State)
	}
	var refusal *domain.AdmitRefusal
	if _, err := be.admit("b.p1", "b"); !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, "20 GiB free in builds") || !strings.Contains(refusal.Reason, "not enough room") {
		t.Errorf("a second admission while the first holds its claim: %v", err)
	}
	if again, err := be.admit("a.p1", "a"); err != nil || again.Job != "a.p1" {
		t.Errorf("the same placement again: %+v %v", again, err)
	}
	// the same head job under a new member job id (the head gave the first answer up) gets
	// the job it has here, not a second copy
	if again, err := be.admit("a.p2", "a"); err != nil || again.Job != "a.p1" || again.Reason != "already admitted" {
		t.Errorf("the same head job again under another id: %+v %v", again, err)
	}
	if _, err := be.svc.Get(context.Background(), "a.p2"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("a second copy was made: %v", err)
	}
	if _, err := be.admit("a.p1", "other"); !errors.As(err, &refusal) {
		t.Errorf("an id taken by another placement: %v", err)
	}
	v, _ := be.svc.Claims(context.Background(), nil)
	if v.BuildsRunning != 1 || v.Builds.FreeGiB != 20 {
		t.Errorf("claims with one admitted build: running %d, %+v", v.BuildsRunning, v.Builds)
	}
	// the admitted build runs; its claim is the run's now, and it ends
	be.run(be.is("a.p1", domain.JobDone), nil)
	if v, _ := be.svc.Claims(context.Background(), nil); v.BuildsRunning != 0 || v.Builds.FreeGiB != 44 {
		t.Errorf("claims after the build: running %d, %+v", v.BuildsRunning, v.Builds)
	}
	// a pending build of the member's own keeps placements out
	be.submit(be.buildDoc("local", "main"))
	if _, err := be.admit("c.p1", "c"); !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, "jobs wait in its build lane") {
		t.Errorf("with a local build pending: %v", err)
	}
}

// Admissions at the same moment are decided one at a time against the claims: with room for
// two builds of 8 GiB and two slots, exactly two of eight are taken.
func TestMemberAdmissionIsAtomic(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.member()
	var wg sync.WaitGroup
	var mu sync.Mutex
	taken, refused := 0, 0
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := be.admit(fmt.Sprintf("j%d.p1", i), fmt.Sprintf("j%d", i))
			mu.Lock()
			defer mu.Unlock()
			var refusal *domain.AdmitRefusal
			switch {
			case err == nil:
				taken++
			case errors.As(err, &refusal):
				refused++
			default:
				t.Errorf("admission %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if taken != 2 || refused != 6 {
		t.Errorf("taken %d, refused %d; want 2 and 6", taken, refused)
	}
	list, err := be.svc.PlacedJobs(context.Background(), "head")
	if err != nil || len(list) != 2 {
		t.Errorf("placed jobs: %v %v", list, err)
	}
	if list, _ := be.svc.PlacedJobs(context.Background(), "other"); len(list) != 0 {
		t.Errorf("another head's placed jobs: %v", list)
	}
}
