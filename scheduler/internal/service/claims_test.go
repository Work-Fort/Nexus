package service_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// holdBuilds makes the profile's second step wait while the file hold exists; it returns
// the file's path (created).
func (be *buildEnv) holdBuilds() string {
	hold := filepath.Join(be.dir, "hold")
	be.write("../hold", "")
	be.prof.Steps[1].Argv = append(be.prof.Steps[1].Argv, "--hold-file", hold)
	return hold
}

func (be *buildEnv) queue() *domain.QueueState {
	be.t.Helper()
	q, err := be.svc.Queue(context.Background())
	if err != nil {
		be.t.Fatal(err)
	}
	return q
}

func (be *buildEnv) holdOf(id string) string {
	be.t.Helper()
	jobs, _, err := be.svc.List(context.Background(), domain.JobFilter{})
	if err != nil {
		be.t.Fatal(err)
	}
	for _, j := range jobs {
		if j.ID == id {
			return j.Hold
		}
	}
	return ""
}

// pending reports whether the job exists and is pending.
func (be *buildEnv) pending(id string) bool {
	j, err := be.store.GetJob(context.Background(), id)
	return err == nil && j.State == domain.JobPending
}

// done reports whether the job exists and is done.
func (be *buildEnv) done(id string) bool {
	j, err := be.store.GetJob(context.Background(), id)
	return err == nil && j.State == domain.JobDone
}

func before(t *testing.T, what string, a, b *time.Time) {
	t.Helper()
	if a == nil || b == nil || a.After(*b) {
		t.Errorf("%s: %v is not before %v", what, a, b)
	}
}

// A quiet job waits for the running build to end, no new build starts while it waits or
// runs, and the builds go on after it.
func TestQuietJobWaitsForBuildsAndHoldsNewOnes(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	hold := be.holdBuilds()
	be.submit(be.buildDoc("b1", "main"))
	quiet := strings.Replace(be.doc("q1", base, 0, "fake", "--spans", "3", "--sleep", "0.3"), `"owner"`, `"quiet":true,"owner"`, 1)
	var sawQuietWait, sawHeld, sawHeldWhileRunning bool
	be.run(func() bool {
		q := be.queue()
		switch {
		case len(q.Builds) == 1 && be.pending("q1") && be.pending("b2"):
			if strings.HasPrefix(be.holdOf("q1"), "waiting for quiet: 1 build running") {
				sawQuietWait = true
			}
			if q.BuildsHeld == "quiet job q1" && !sawHeld { // once: the hold is removed right after
				sawHeld = true
				// what a client placing a build reads: the quiet hold, the running build and its claim
				v, err := be.svc.Claims(context.Background(), nil)
				if err != nil || !v.QuietHold || v.BuildsRunning != 1 || v.BuildSlots != 2 || v.Builds.FreeGiB != 40 || v.Models.FreeGiB != 56 || v.Pending["build"] != 1 || v.Pending["main"] != 1 {
					t.Errorf("claims while q1 waits: %+v %+v %+v %v", v, v.Builds, v.Models, err)
				}
			}
			if sawQuietWait && sawHeld {
				_ = os.Remove(hold)
			}
		case q.CurrentJob == "q1" && be.pending("b2") && q.BuildsHeld == "quiet job q1":
			sawHeldWhileRunning = true
		}
		return be.done("b2")
	}, func() {
		be.submit(quiet)
		be.submit(be.buildDoc("b2", "main"))
	})
	if !sawQuietWait || !sawHeld || !sawHeldWhileRunning {
		t.Errorf("quiet wait seen %v, builds held seen %v, held while the quiet job ran %v", sawQuietWait, sawHeld, sawHeldWhileRunning)
	}
	b1, q1, b2 := be.job("b1"), be.job("q1"), be.job("b2")
	eq(t, "quiet job", q1.State, domain.JobDone)
	before(t, "the build ended before the quiet job started", b1.FinishedAt, q1.StartedAt)
	before(t, "the quiet job ended before the next build started", q1.FinishedAt, b2.StartedAt)
	eq(t, "quiet stored", q1.Spec.Quiet, true)
	if t.Failed() {
		t.Log(be.logs.String())
	}
}

// A build whose claim does not fit waits ("waiting for memory", the build lane held for
// memory) and starts when the claim of the build before it is freed.
func TestBuildWaitsForMemory(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 40) // 64 GiB, the baseline 16: one build of 40 at a time
	hold := be.holdBuilds()
	be.submit(be.buildDoc("b1", "main"))
	be.submit(be.buildDoc("b2", "main"))
	var sawWait bool
	be.run(func() bool {
		q := be.queue()
		// once: the hold is removed right after, and b1 may end between two readings
		if !sawWait && len(q.Builds) == 1 && q.BuildsHeld == "memory" && strings.HasPrefix(be.holdOf("b2"), "waiting for memory: claims 40 GiB, 8.0 GiB free (main 16, builds 40") {
			sawWait = true
			if q.Memory == nil || q.Memory.BuildsGiB != 40 || q.Memory.MainGiB != 16 || q.Memory.Main != "baseline" || q.Memory.UsableGiB != 64 {
				t.Errorf("memory claims: %+v", q.Memory)
			}
			_ = os.Remove(hold)
		}
		return be.is("b2", domain.JobDone)()
	}, nil)
	if !sawWait {
		t.Error("the second build did not wait for memory")
	}
	before(t, "one build after the other", be.job("b1").FinishedAt, be.job("b2").StartedAt)
}

// Kept workspaces hold memory; they are removed, oldest first, before a build waits for it,
// and the one the build reuses is kept.
func TestKeptWorkspacesAreRemovedForAClaim(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.cfg.Policy.Memory = &domain.MemorySettings{CapacityGiB: 20}
	sized := &sizedWorkspaces{BuildWorkspaces: be.ws, sizes: map[string]int64{"other--a": 9 << 30, "other--b": 9 << 30}}
	be.ws = sized
	be.build()
	for _, n := range []string{"other--a", "other--b"} {
		if err := be.ws.Make(n); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(be.ws.Path("other--a"), old, old)
	be.submit(be.buildDoc("b1", "main"))
	be.run(be.is("b1", domain.JobDone), nil)
	if _, err := os.Stat(be.ws.Path("other--a")); err == nil {
		t.Error("the oldest kept workspace was not removed")
	}
	if _, err := os.Stat(be.ws.Path("other--b")); err != nil {
		t.Error("a kept workspace was removed that the claim did not need")
	}
}

// sizedWorkspaces reports the sizes the test gives for some workspaces (no real memory is
// used to prove a claim).
type sizedWorkspaces struct {
	domain.BuildWorkspaces
	sizes map[string]int64
}

func (s *sizedWorkspaces) List() ([]domain.Workspace, error) {
	l, err := s.BuildWorkspaces.List()
	for i := range l {
		if n, ok := s.sizes[l[i].Name]; ok {
			l[i].Bytes = n
		}
	}
	return l, err
}

// A main job whose claim does not fit waits, keeps the jobs behind it and new builds waiting,
// and starts when the build's claim is freed; a build then waits while the main job claims
// the memory.
func TestMainJobWaitsForMemoryAndHoldsBuilds(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 24)
	be.write("images", be.read("images")+engRef+"\n")
	hold := be.holdBuilds()
	be.submit(be.buildDoc("b1", "main"))
	big := strings.Replace(eng1, `"image_tag"`, `"memory_gib":48,"image_tag"`, 1)
	var sawMain, sawHeld bool
	be.run(func() bool {
		q := be.queue()
		if len(q.Builds) == 1 && be.pending("m1") {
			if strings.HasPrefix(be.holdOf("m1"), "waiting for memory: claims 48 GiB, 40.0 GiB free (builds 24") {
				sawMain = true
			}
			if q.BuildsHeld == "main job m1 waits for memory" && be.pending("b2") {
				sawHeld = true
			}
			if sawMain && sawHeld {
				_ = os.Remove(hold)
			}
		}
		return be.done("b2")
	}, func() {
		be.submit(be.doc("m1", big, 0, "fake", "--spans", "2", "--sleep", "0.3"))
		be.submit(be.buildDoc("b2", "main"))
	})
	if !sawMain || !sawHeld {
		t.Errorf("main job waited %v, builds held %v", sawMain, sawHeld)
	}
	b1, m1, b2 := be.job("b1"), be.job("m1"), be.job("b2")
	eq(t, "main job", m1.State, domain.JobDone)
	before(t, "the build ended before the main job started", b1.FinishedAt, m1.StartedAt)
	before(t, "the main job ended before the next build started", m1.FinishedAt, b2.StartedAt)
}

// Without a memory block nothing is claimed: no memory in the queue's answer, and two builds
// whose claims would not fit run together.
func TestNoMemoryBlockNoClaims(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 60)
	be.cfg.Policy.Memory = nil
	be.build()
	hold := be.holdBuilds()
	be.submit(be.buildDoc("b1", "main"))
	be.submit(be.buildDoc("b2", "main"))
	be.run(func() bool {
		if q := be.queue(); len(q.Builds) == 2 {
			if q.Memory != nil {
				t.Errorf("memory without a block: %+v", q.Memory)
			}
			_ = os.Remove(hold)
		}
		return be.is("b2", domain.JobDone)() && be.is("b1", domain.JobDone)()
	}, nil)
}

// A main job whose claim can never fit (over the usable memory, or over pools.models) is told
// so when it is checked and submitted, and runs as without claims: beside a build whose claim
// leaves it no room, without waiting. A claim that fits draws no warning.
func TestMainClaimThatCanNeverFitIsNotEnforced(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 24)
	be.write("images", be.read("images")+engRef+"\n")
	ctx := context.Background()
	warn := func(memGiB string) []string {
		t.Helper()
		doc := be.doc("w", strings.Replace(eng1, `"image_tag"`, `"memory_gib":`+memGiB+`,"image_tag"`, 1), 0, "fake")
		spec, err := be.svc.Validate(ctx, []byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return be.svc.Warnings(ctx, spec)
	}
	eq(t, "over the usable memory", strings.Join(warn("80"), "|"),
		"claim 80 GiB exceeds the usable 64 GiB (memory.capacity_gib less reserved_gib): not enforced for this job, which runs as without claims")
	eq(t, "a claim that fits", len(warn("40")), 0)
	be.cfg.Policy.Memory.ModelsPool = 32
	eq(t, "over the models pool", strings.Join(warn("40"), "|"),
		"claim 40 GiB exceeds the models pool of 32 GiB (memory.pools.models): not enforced for this job, which runs as without claims")
	be.cfg.Policy.Memory.ModelsPool = 0

	hold := be.holdBuilds()
	be.submit(be.buildDoc("b1", "main"))
	huge := strings.Replace(eng1, `"image_tag"`, `"memory_gib":80,"image_tag"`, 1)
	be.run(func() bool {
		if be.done("m1") {
			_ = os.Remove(hold)
		}
		return be.done("b1")
	}, func() {
		be.submit(be.doc("m1", huge, 0, "fake", "--spans", "1"))
	})
	before(t, "the main job ran while the build held its claim", be.job("m1").FinishedAt, be.job("b1").FinishedAt)
}
