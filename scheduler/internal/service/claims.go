package service

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Memory claims (README, "Memory claims"): with a memory block, the main lane's job and each
// build claim memory, and a job starts only while what it claims fits in the machine's usable
// memory (and in its pool). Kept build workspaces hold memory too; they are removed, oldest
// first, before a job waits for them. A quiet job keeps builds from running beside it.

// holds is what keeps pending jobs and the build lane waiting now: memory and quiet jobs.
type holds struct {
	mu sync.Mutex
	// job: why each pending job waits (a sentence of numbers and ids), and since when.
	job map[string]holdNote
	// quietWait and memWait: the main-lane (or background) job that waits for the builds to
	// end, or for memory builds hold, as the main lane last looked; builds do not start while
	// such a record is fresh and its job pending.
	quietWait, memWait holdNote
	// builds: why the build lane holds its pending builds now ("" when it does not).
	builds string
}

type holdNote struct {
	id, why string
	at      time.Time
}

func (h *holds) set(id, why string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.job == nil {
		h.job = map[string]holdNote{}
	}
	n, ok := h.job[id]
	if !ok {
		n.at = now
	}
	n.id, n.why = id, why
	h.job[id] = n
}

func (h *holds) clear(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.job, id)
}

func (h *holds) of(id string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.job[id].why
}

const bytesPerGiB = float64(1 << 30)

// mainClaimOf is what a main-lane job claims: its engine's memory_gib, else what the
// baseline server holds; nothing for a job that runs with the server stopped.
func (r *Runner) mainClaimOf(j *domain.Job) float64 { return r.specClaim(&j.Spec) }

// specClaim is what a main-lane job of spec claims (see mainClaimOf).
func (r *Runner) specClaim(spec *domain.JobSpec) float64 {
	m := r.policy().Memory
	switch {
	case m == nil:
		return 0
	case spec.Server.Stopped:
		return 0
	case spec.Server.Engine != "" && spec.Server.MemoryGiB > 0:
		return float64(spec.Server.MemoryGiB)
	}
	return m.BaselineGiB
}

// claimWarnings: a main-lane job whose claim can never fit runs as without claims; the
// answers to a submit and a validate say so.
func (r *Runner) claimWarnings(spec *domain.JobSpec) []string {
	if spec.Server.Engine != "" && spec.Server.MemoryGiB <= 0 && spec.LaneName() == domain.LaneMain && r.engineCapGiB(spec.Server) <= 0 {
		return []string{"the engine runs uncapped: the job sets no server.memory_gib and the daemon has no memory policy, so its container has no memory limit"}
	}
	if r.policy().Memory == nil || spec.LaneName() != domain.LaneMain {
		return nil
	}
	if why := r.policy().Memory.MainClaimUnenforced(r.specClaim(spec)); why != "" {
		return []string{why + ": not enforced for this job, which runs as without claims"}
	}
	return nil
}

// claimsNow adds up what is claimed now. ws are the build workspaces with their sizes, used
// the ones builds use; the kept ones (no build uses them) are listed oldest first.
func (r *Runner) claimsNow(ctx context.Context) (domain.MemoryClaims, []domain.Workspace) {
	return r.claimsBut(ctx, "")
}

// claimsBut is claimsNow without the admission of job but (the job asking: its own placement
// does not stand in its way).
func (r *Runner) claimsBut(ctx context.Context, but string) (domain.MemoryClaims, []domain.Workspace) {
	m := r.policy().Memory
	c := domain.MemoryClaims{CapacityGiB: m.CapacityGiB, ReservedGiB: m.ReservedGiB, UsableGiB: m.Usable(),
		ModelsPoolGiB: m.ModelsPool, BuildsPoolGiB: m.BuildsPool}
	if r.hw != nil {
		// running hardware VMs hold their bounded memory: it is not usable by jobs
		r.syncHardwareUsable()
		c.HardwareVMs = r.hw.HardwareVMs()
		c.HardwareVMsGiB = float64(r.hw.VMMemoryBytes()) / bytesPerGiB
		c.UsableGiB = max(c.UsableGiB-c.HardwareVMsGiB, 0)
	}
	// the main lane: the job that runs, or a paused one that holds the server, else the
	// baseline server
	c.Main, c.MainGiB = "baseline", m.BaselineGiB
	if cur := r.snapshot().CurrentJob; cur != "" {
		if j, err := r.store.GetJob(ctx, cur); err == nil {
			c.Main, c.MainGiB = j.ID, r.mainClaimOf(j)
		}
	} else if paused, _, err := r.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 20}); err == nil {
		for _, j := range paused {
			if j.Run.Pause == nil || j.Run.Pause.Server != domain.ServerYield {
				c.Main, c.MainGiB = j.ID, r.mainClaimOf(j)
				break
			}
		}
	}
	if r.bl != nil {
		r.bl.mu.Lock()
		for _, run := range r.bl.runs {
			c.BuildsGiB += float64(run.claim)
			c.Builds++
		}
		r.bl.mu.Unlock()
	}
	for _, a := range r.placed.pending(ctx, r, but) {
		switch a.claim.Pool {
		case "builds":
			c.BuildsGiB += a.claim.GiB
			c.Builds++
		case "models":
			if c.Main == "baseline" {
				c.Main, c.MainGiB = a.id, a.claim.GiB
			}
		}
	}
	var kept []domain.Workspace
	if r.builds != nil {
		list, _ := r.builds.ws.List()
		used := r.builds.used()
		for _, w := range list {
			if used[w.Name] == "" {
				kept = append(kept, w)
				c.KeptGiB += float64(w.Bytes) / bytesPerGiB
			}
			c.Workspaces++
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Used.Before(kept[j].Used) })
	c.FreeGiB = c.UsableGiB - c.MainGiB - c.BuildsGiB - c.KeptGiB
	return c, kept
}

// evictFor removes kept workspaces, oldest first, until need GiB more are free or none is
// left; except is a workspace not to remove (the one the build would reuse). It returns
// the GiB freed.
func (r *Runner) evictFor(kept []domain.Workspace, need float64, except string) float64 {
	freed := 0.0
	for _, w := range kept {
		if freed >= need {
			break
		}
		if w.Name == except {
			continue
		}
		if r.builds.inUseBy(w.Name) != "" {
			continue // a build took it meanwhile
		}
		if err := r.builds.ws.Remove(w.Name); err != nil {
			r.log.Warn("a kept workspace could not be removed", "workspace", w.Name, "error", errText(err))
			continue
		}
		r.log.Info("a kept workspace is removed for memory", "workspace", w.Name, "gib", fmt.Sprintf("%.1f", float64(w.Bytes)/bytesPerGiB))
		freed += float64(w.Bytes) / bytesPerGiB
	}
	return freed
}

func (bs *buildState) inUseBy(name string) string {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	return bs.inUse[name]
}

// reusable is the kept workspace a build would take (see acquire), "" for none.
func (bs *buildState) reusable(job *domain.Job, kept []domain.Workspace) string {
	if !bs.set.KeepWorkspaces {
		return ""
	}
	key := workspaceKey(job.Spec.Build)
	for _, w := range kept {
		if w.Name == key || len(w.Name) > len(key) && w.Name[:len(key)+1] == key+"." {
			return w.Name
		}
	}
	return ""
}

// fresh reports whether a hold record of the main lane is recent: the main lane looks again
// at every idle poll while its job waits, and a record it stopped renewing is old.
func (r *Runner) freshHold(n holdNote) bool {
	if n.id == "" {
		return false
	}
	poll := r.cfg.IdlePoll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	return r.now().Sub(n.at) < 3*poll+2*time.Second
}

// quietRunning names a quiet job that is active now (main lane or background, from its start
// to its end, read from the store so a job the main lane has just taken counts), "" when none.
func (r *Runner) quietRunning(ctx context.Context) string {
	if cur := r.snapshot().CurrentJob; cur != "" { // taken by the main lane, perhaps not started yet
		if j, err := r.store.GetJob(ctx, cur); err == nil && j.Spec.Quiet {
			return cur
		}
	}
	for _, lane := range []string{domain.LaneMain, domain.LaneBackground} {
		jobs, _, err := r.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}, Lane: lane, Limit: 20})
		if err != nil {
			continue
		}
		for _, j := range jobs {
			if j.Spec.Quiet {
				return j.ID
			}
		}
	}
	return ""
}

// stillPending reports whether a job is still pending.
func (r *Runner) stillPending(ctx context.Context, id string) bool {
	j, err := r.store.GetJob(ctx, id)
	return err == nil && j.State == domain.JobPending
}

// nextMainCandidate is the main lane's next pending job while the lane is free (no job runs
// and no paused job holds the server), as the order has it, passing over jobs that wait for
// their start_when or a lease; nil otherwise.
func (r *Runner) nextMainCandidate(ctx context.Context) *domain.Job {
	if r.snapshot().CurrentJob != "" {
		return nil
	}
	if paused, _, err := r.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 20}); err == nil {
		for _, j := range paused {
			if j.Run.Pause == nil || j.Run.Pause.Server != domain.ServerYield {
				return nil
			}
		}
	}
	jobs, err := r.store.PendingInOrder(ctx, domain.LaneMain, "")
	if err != nil {
		return nil
	}
	for _, j := range jobs {
		if j.Spec.Lease != nil || j.Spec.Server.Worker != nil || j.Spec.ClusterJob || r.startWaitOf(j.ID) != nil || len(j.Spec.StartAfter) > 0 && j.DependencyWait != "" {
			continue
		}
		if j.Spec.StartWhen != "" || len(j.Spec.StartAfter) > 0 {
			continue // its gate is the main lane's to evaluate
		}
		return j
	}
	return nil
}

// buildAdmits decides whether a pending build starts now: no quiet job runs or waits for the
// builds, no main job waits for memory, and its claim fits (kept workspaces are removed,
// oldest first, to make it fit). Why it waits is kept for the queue's answer.
func (r *Runner) buildAdmits(ctx context.Context, job *domain.Job) bool {
	r.admitMu.Lock() // a member's admission and this decision see each other (cluster.go)
	defer r.admitMu.Unlock()
	h := &r.holds
	hold := func(builds, why string) bool {
		h.mu.Lock()
		changed := h.builds != builds
		h.builds = builds
		h.mu.Unlock()
		h.set(job.ID, why, r.now())
		if changed && r.changes != nil {
			r.changes.bump()
		}
		return false
	}
	// The main lane's next job, when the lane is free, is read first: a job the main lane
	// takes meanwhile is then its current job, which quietRunning reads.
	next := r.nextMainCandidate(ctx)
	if q := r.quietRunning(ctx); q != "" {
		return hold("quiet job "+q, "waiting: builds held while quiet job "+q+" runs")
	}
	h.mu.Lock()
	qw, mw := h.quietWait, h.memWait
	h.mu.Unlock()
	if r.freshHold(qw) && r.stillPending(ctx, qw.id) {
		return hold("quiet job "+qw.id, "waiting: builds held for quiet job "+qw.id+", which waits for the running builds to end")
	}
	if r.freshHold(mw) && r.stillPending(ctx, mw.id) {
		return hold("main job "+mw.id+" waits for memory", "waiting: builds held while main job "+mw.id+" waits for memory")
	}
	// The main lane's next job: a quiet one, or one whose claim would no longer fit beside
	// this build, goes first (the main lane may not have looked at it yet).
	if next != nil && next.Spec.Quiet {
		return hold("quiet job "+next.ID, "waiting: builds held for quiet job "+next.ID+", which is next in the main lane")
	}
	if r.policy().Memory != nil {
		need := float64(job.Spec.Build.MemoryGiB)
		c, kept := r.claimsBut(ctx, job.ID)
		if next != nil {
			if mn := r.mainClaimOf(next); r.policy().Memory.MainClaimUnenforced(mn) == "" && mn > c.UsableGiB-c.BuildsGiB-need && mn > c.MainGiB {
				return hold("main job "+next.ID+" waits for memory", "waiting: builds held while main job "+next.ID+" needs the memory")
			}
		}
		reuse := r.builds.reusable(job, kept)
		free := c.FreeGiB
		poolUsed := c.BuildsGiB + c.KeptGiB
		for _, w := range kept {
			if w.Name == reuse { // its files become part of this build's claim
				free += float64(w.Bytes) / bytesPerGiB
				poolUsed -= float64(w.Bytes) / bytesPerGiB
			}
		}
		short := need - free
		if p := c.BuildsPoolGiB; p > 0 {
			short = max(short, poolUsed+need-p)
		}
		if short > 0 {
			freed := r.evictFor(kept, short, reuse)
			if freed < short {
				why := fmt.Sprintf("waiting for memory: claims %g GiB, %.1f GiB free (main %g, builds %g, kept workspaces %.1f, reserved %g)",
					need, free+freed, c.MainGiB, c.BuildsGiB, c.KeptGiB-freed, c.ReservedGiB)
				if p := c.BuildsPoolGiB; p > 0 && poolUsed-freed+need > p {
					why = fmt.Sprintf("waiting for memory: claims %g GiB, the builds pool of %g GiB has %.1f claimed", need, p, poolUsed-freed)
				}
				return hold("memory", why)
			}
		}
	}
	// the claim (memory, the devices it uses shared, and the machine for a quiet build) is
	// reserved in the node's hardware ledger in the same step, so a VM start competing for
	// the last memory or for a device cannot also take it
	gib := 0.0
	if r.policy().Memory != nil && job.Spec.Build != nil {
		gib = float64(job.Spec.Build.MemoryGiB)
	}
	if err := r.reserveJobHardware(ctx, job, gib); err != nil {
		return hold("hardware", "waiting for the node's hardware: "+err.Error())
	}
	h.mu.Lock()
	changed := h.builds != ""
	h.builds = ""
	h.mu.Unlock()
	h.clear(job.ID)
	if changed && r.changes != nil {
		r.changes.bump()
	}
	return true
}

// mainHeld decides whether the main lane's next job waits: a quiet job while builds run, a
// job whose claim does not fit (kept workspaces are removed first). The lane then waits for
// it, so the jobs behind it do not pass it, and builds wait for it too.
func (r *Runner) mainHeld(ctx context.Context, j *domain.Job) bool {
	if j == nil || j.Spec.Lease != nil {
		return false
	}
	r.admitMu.Lock()
	defer r.admitMu.Unlock()
	h := &r.holds
	now := r.now()
	if j.Spec.Quiet && r.bl != nil {
		if n := r.bl.count(); n > 0 {
			h.mu.Lock()
			h.quietWait = holdNote{id: j.ID, at: now}
			h.mu.Unlock()
			h.set(j.ID, quietWords(n), now)
			return true
		}
	}
	if j.Spec.Quiet {
		if why := r.hardwareVMHold(); why != "" {
			h.set(j.ID, why, now)
			return true
		}
	}
	if r.policy().Memory != nil && j.Spec.LaneName() == domain.LaneMain {
		need := r.mainClaimOf(j)
		c, kept := r.claimsBut(ctx, j.ID)
		// the main lane is free when its next job is chosen: what it claims replaces the
		// baseline's (or the claim of the job that held it)
		free := c.UsableGiB - c.BuildsGiB - c.KeptGiB
		short := need - free
		if r.policy().Memory.MainClaimUnenforced(need) != "" {
			short = 0 // a claim that can never fit does not hold the lane forever (it runs as without claims)
		}
		if short > 0 {
			if freed := r.evictFor(kept, short, ""); freed < short {
				h.mu.Lock()
				h.memWait = holdNote{id: j.ID, at: now}
				h.mu.Unlock()
				h.set(j.ID, fmt.Sprintf("waiting for memory: claims %g GiB, %.1f GiB free (builds %g, kept workspaces %.1f, reserved %g)",
					need, free+freed, c.BuildsGiB, c.KeptGiB-freed, c.ReservedGiB), now)
				return true
			}
		}
		if short <= 0 && r.policy().Memory.MainClaimUnenforced(need) == "" {
			// the main lane's claim is reserved in the node's hardware ledger in the same
			// step, so a VM start competing for the last memory cannot also take it
			if err := r.reserveJobClaim(mainLaneClaimID, need); err != nil {
				h.mu.Lock()
				h.memWait = holdNote{id: j.ID, at: now}
				h.mu.Unlock()
				h.set(j.ID, "waiting for memory: "+err.Error(), now)
				return true
			}
		}
	}
	// the job's devices (shared) and, for a quiet job, the machine are reserved in the
	// node's hardware ledger in one step, so a hardware VM starting meanwhile can't take
	// them, nor this job start beside it
	if err := r.reserveJobHardware(ctx, j, 0); err != nil {
		h.set(j.ID, "waiting for the node's hardware: "+err.Error(), now)
		return true
	}
	h.mu.Lock()
	if h.quietWait.id == j.ID {
		h.quietWait = holdNote{}
	}
	if h.memWait.id == j.ID {
		h.memWait = holdNote{}
	}
	h.mu.Unlock()
	h.clear(j.ID)
	return false
}

// quietHeld: a quiet background job waits while builds run, as a quiet main job does.
func (r *Runner) quietHeld(_ context.Context, j *domain.Job) bool {
	if !j.Spec.Quiet {
		return false
	}
	now := r.now()
	if why := r.hardwareVMHold(); why != "" {
		r.holds.set(j.ID, why, now)
		return true
	}
	if r.bl == nil {
		return false
	}
	if n := r.bl.count(); n > 0 {
		r.holds.mu.Lock()
		r.holds.quietWait = holdNote{id: j.ID, at: now}
		r.holds.mu.Unlock()
		r.holds.set(j.ID, quietWords(n), now)
		return true
	}
	r.holds.mu.Lock()
	if r.holds.quietWait.id == j.ID {
		r.holds.quietWait = holdNote{}
	}
	r.holds.mu.Unlock()
	r.holds.clear(j.ID)
	return false
}

// annotateHold sets Hold on the pending jobs that wait for memory or a quiet job.
func (r *Runner) annotateHold(jobs ...*domain.Job) {
	for _, j := range jobs {
		if j != nil && j.State == domain.JobPending {
			j.Hold = r.holds.of(j.ID)
			if h := r.held.get(); h != "" && j.Spec.Lease == nil {
				j.Hold = h
			}
		}
	}
}

// memoryClaims is the memory block's view for the queue's answer (nil without one).
func (r *Runner) memoryClaims(ctx context.Context) *domain.MemoryClaims {
	if r.policy().Memory == nil {
		return nil
	}
	c, _ := r.claimsNow(ctx)
	return &c
}

// quietWords is the hold of a quiet job that waits for n running builds.
func quietWords(n int) string {
	if n == 1 {
		return "waiting for quiet: 1 build running"
	}
	return fmt.Sprintf("waiting for quiet: %d builds running", n)
}
