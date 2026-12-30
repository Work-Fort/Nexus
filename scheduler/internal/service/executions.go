// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// executions records each execution of a job as it happens (GET
// /v1/jobs/{id}/execution-attempts). An attempt is live while this daemon runs it. One that is
// open in the store but not live is of a paused job, of a step left running, or of a daemon
// that is gone: which of them is decided where the job is taken up again, never by the
// record. Nothing here fails a job: a write that fails is logged, and the next one writes the
// whole attempt again.
type executions struct {
	store domain.ExecutionStore
	node  string
	now   func() time.Time
	log   *slog.Logger

	mu   sync.Mutex
	live map[string]*domain.ExecutionAttempt // by job
	// heartbeat: when the daemon before this one was last known to be alive (0: not known).
	heartbeat int64
}

func newExecutions(store domain.ExecutionStore, node string, now func() time.Time, log *slog.Logger) *executions {
	if node == "" {
		node, _ = os.Hostname()
	}
	if node == "" {
		node = "local"
	}
	return &executions{store: store, node: node, now: now, log: log, live: map[string]*domain.ExecutionAttempt{}}
}

// allocation is what an execution was admitted with; nil: not known.
type allocation struct {
	memoryMiB *int32
	classes   *[]string
}

func (x *executions) save(a *domain.ExecutionAttempt) {
	if err := x.store.SaveExecution(context.Background(), a); err != nil {
		x.log.Error("execution attempt not recorded", "job", a.JobID, "attempt", a.ID, "error", errText(err))
	}
}

// open is the job's attempt that has not ended, live or stored; nil when there is none.
func (x *executions) open(jobID string) *domain.ExecutionAttempt {
	if a := x.live[jobID]; a != nil {
		return a
	}
	list, err := x.store.ListExecutions(context.Background(), jobID)
	if err != nil {
		x.log.Error("execution attempts not read", "job", jobID, "error", errText(err))
		return nil
	}
	for _, a := range list {
		if a.State == domain.ExecutionRunning {
			return a
		}
	}
	return nil
}

func (x *executions) mint(job *domain.Job, role domain.ExecutionRole, started *time.Time) *domain.ExecutionAttempt {
	return &domain.ExecutionAttempt{ID: "exa_" + uuid.NewString(), JobID: job.ID, Attempt: max(job.Attempt, 1), RetryOf: job.RetryOf, Role: role,
		NodeID: x.node, State: domain.ExecutionRunning, StartedAt: started, Evidence: domain.EvidenceUnknown, Reason: domain.ReasonStillRunning}
}

func (x *executions) worker(job *domain.Job, al allocation, started *time.Time) *domain.ExecutionAttempt {
	a := x.mint(job, domain.ExecutionWorker, started)
	if pb := job.Spec.PlacedBy; pb != nil {
		a.HeadJobID = pb.Job
	}
	a.MemoryMiB, a.DeviceClasses = al.memoryMiB, al.classes
	return a
}

// begin starts an execution of the job, or goes on with the one a pause left open.
func (x *executions) begin(job *domain.Job, al allocation) {
	x.mu.Lock()
	defer x.mu.Unlock()
	a := x.open(job.ID)
	if a == nil {
		now := x.now().UTC()
		a = x.worker(job, al, &now)
		x.save(a)
	}
	x.live[job.ID] = a
}

// change applies fn to the job's live attempt and stores it; without one it does nothing.
func (x *executions) change(jobID string, fn func(a *domain.ExecutionAttempt, now time.Time)) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if a := x.live[jobID]; a != nil {
		fn(a, x.now().UTC())
		x.save(a)
	}
}

func stepID(i int) string { return fmt.Sprintf("step-%d", i+1) }

// stepOf names step i in a record (-1: no step).
func stepOf(job *domain.Job, i int) (id, name string) {
	if i < 0 || i >= len(job.Run.Steps) {
		return "", ""
	}
	return stepID(i), job.Run.Steps[i].Name
}

// enter says what the execution does from now on, concerning step i (-1: none).
func (x *executions) enter(job *domain.Job, kind domain.ExecutionPhaseKind, i int) {
	id, name := stepOf(job, i)
	x.change(job.ID, func(a *domain.ExecutionAttempt, now time.Time) { a.EnterPhase(kind, id, name, now) })
}

// leave says that nothing of the execution runs from now on (a wait, a pause, a gap).
func (x *executions) leave(job *domain.Job) {
	x.change(job.ID, func(a *domain.ExecutionAttempt, now time.Time) { a.EndPhase(now) })
}

// uncertain records that nobody can tell whether step i's command was launched.
func (x *executions) uncertain(job *domain.Job, i int) {
	id, name := stepOf(job, i)
	x.change(job.ID, func(a *domain.ExecutionAttempt, now time.Time) {
		a.EndPhase(now)
		a.AddPhase(domain.ExecutionPhase{Kind: domain.PhaseCommand, StepID: id, StepName: name,
			Evidence: domain.EvidenceUnknown, Reason: domain.ReasonLaunchUncertain})
	})
}

// suspend lets go of a paused job's execution: it stays open, in no phase, and goes on with
// the same ID when the job is resumed.
func (x *executions) suspend(job *domain.Job) {
	x.leave(job)
	x.letGo(job)
}

// letGo lets go of an execution whose step runs on without this daemon. Its phase stays open.
func (x *executions) letGo(job *domain.Job) {
	x.mu.Lock()
	defer x.mu.Unlock()
	delete(x.live, job.ID)
}

// noCommands records the known zero of the steps that began and ended without their command
// being launched, and of an execution that launched none at all. fetched says that the first
// step is a build's fetch that succeeded: it has no command of its own.
func noCommands(a *domain.ExecutionAttempt, fetched bool) {
	names := map[string]string{}
	var order []string
	launched := map[string]bool{}
	ran := false
	for _, p := range a.Phases {
		if p.Kind == domain.PhaseCommand || p.Kind == domain.PhaseMixed {
			launched[p.StepID], ran = true, true
		}
		if _, seen := names[p.StepID]; p.StepID != "" && !seen {
			names[p.StepID] = p.StepName
			order = append(order, p.StepID)
		}
	}
	for _, id := range order {
		if !launched[id] && (!fetched || id != stepID(0)) {
			a.NoCommand(id, names[id])
			ran = true
		}
	}
	if !ran {
		a.NoCommand("", "")
	}
}

func fetchedOK(job *domain.Job) bool {
	return job.Spec.IsBuild() && len(job.Run.Steps) > 0 && job.Run.Steps[0].Outcome == domain.OutcomeOK
}

// end ends the job's execution now, as this daemon sees it: a live one, or the one a pause
// left open. An execution that ended already stays as it is.
func (x *executions) end(job *domain.Job, state domain.ExecutionState) {
	x.mu.Lock()
	defer x.mu.Unlock()
	a := x.open(job.ID)
	if a == nil || a.Role != domain.ExecutionWorker {
		return
	}
	now := x.now().UTC()
	a.EndPhase(now)
	noCommands(a, fetchedOK(job))
	a.End(state, &now, domain.EvidenceMeasured, "")
	x.save(a)
	delete(x.live, job.ID)
}

// settle ends, as interrupted, an execution whose run returned without ending it, pausing it
// or leaving its step running (the daemon stops, or the machine failed under it).
func (x *executions) settle(job *domain.Job) {
	x.mu.Lock()
	live := x.live[job.ID] != nil
	x.mu.Unlock()
	if live {
		x.end(job, domain.ExecutionInterrupted)
	}
}

// reattach goes on with the execution of a step an earlier daemon started: the same attempt
// and the same phase. running: the step still runs, so it ran for all of the time nobody
// watched. Otherwise it ended meanwhile: at exited when the step's launcher recorded that,
// else at a time nobody knows.
func (x *executions) reattach(job *domain.Job, al allocation, i int, running bool, exited *time.Time) {
	kind := domain.PhaseCommand
	if domain.IsCloudStepUnit(job.Run.Steps[i].Unit) {
		kind = domain.PhaseMixed
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	a := x.open(job.ID)
	if a == nil { // started before executions were recorded
		a = x.worker(job, al, job.StartedAt)
	}
	id, name := stepOf(job, i)
	if p := a.OpenPhase(); p == nil || p.StepID != id || p.Kind != kind {
		// the daemon went away between the launch and its record: the start is not known
		a.EndPhaseUnknown(domain.ReasonDaemonRestart)
		a.AddPhase(domain.ExecutionPhase{Kind: kind, StepID: id, StepName: name, Evidence: domain.EvidenceUnknown,
			Reason: domain.ReasonStartNotRecorded, Open: true})
	}
	switch {
	case running:
	case exited != nil:
		a.EndPhaseApprox(*exited, domain.ReasonExitRecord)
	default:
		a.EndPhaseUnknown(domain.ReasonEndedUnwatched)
	}
	x.save(a)
	x.live[job.ID] = a
}

// adopt goes on with the execution an earlier daemon left open, as it is.
func (x *executions) adopt(job *domain.Job) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if a := x.open(job.ID); a != nil {
		x.live[job.ID] = a
	}
}

// orphaned is what is known of a job an earlier daemon left unfinished, with no step to take
// over.
type orphaned struct {
	again    bool // something of it is executed again, or it ends here: this execution is over
	killed   bool // its command still ran and was killed just now
	outlives bool // its command could go on after its daemon
}

// recovered ends what an earlier daemon left open. The daemon's own work ended with it, at its
// last heartbeat or a little later. A command that could outlive it ended nobody knows when.
func (x *executions) recovered(job *domain.Job, o orphaned) {
	x.mu.Lock()
	defer x.mu.Unlock()
	a := x.open(job.ID)
	if a == nil || x.live[job.ID] != nil {
		return
	}
	now := x.now().UTC()
	// by is when something that began at start ended, by the last heartbeat; nil: not known
	by := func(start *time.Time) *time.Time {
		if start == nil || x.heartbeat <= start.UnixMilli() {
			return nil
		}
		t := time.UnixMilli(min(x.heartbeat, now.UnixMilli())).UTC()
		return &t
	}
	var end *time.Time
	ev, reason := domain.EvidenceUnknown, domain.ReasonDaemonRestart
	p := a.OpenPhase()
	uncertain := p != nil && p.Kind == domain.PhaseSetup && p.StepID != ""
	switch {
	case p == nil:
		end = by(a.StartedAt)
	case (p.Kind == domain.PhaseCommand || p.Kind == domain.PhaseMixed) && o.killed:
		a.EndPhase(now)
		end, ev, reason = &now, domain.EvidenceMeasured, ""
	case (p.Kind == domain.PhaseCommand || p.Kind == domain.PhaseMixed) && o.outlives:
		a.EndPhaseUnknown(domain.ReasonDaemonRestart)
	default:
		if end = by(p.StartedAt); end != nil {
			a.EndPhaseApprox(*end, domain.ReasonLastHeartbeat)
		} else {
			a.EndPhaseUnknown(domain.ReasonDaemonRestart)
		}
	}
	if uncertain {
		p := a.Phases[len(a.Phases)-1]
		a.AddPhase(domain.ExecutionPhase{Kind: domain.PhaseCommand, StepID: p.StepID, StepName: p.StepName,
			Evidence: domain.EvidenceUnknown, Reason: domain.ReasonDaemonRestart})
	}
	if !o.again {
		x.save(a)
		x.live[job.ID] = a
		return
	}
	if end != nil && ev == domain.EvidenceUnknown {
		ev, reason = domain.EvidenceApproximate, domain.ReasonLastHeartbeat
	}
	noCommands(a, fetchedOK(job))
	a.End(domain.ExecutionInterrupted, end, ev, reason)
	x.save(a)
}

// placed records that this head placed its job on a member, once for each placement.
func (x *executions) placed(job *domain.Job, member, memberJob string, at time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if a := x.open(job.ID); a != nil {
		if a.Role == domain.ExecutionHead && a.Member == member && a.MemberJobID == memberJob {
			return
		}
		a.End(domain.ExecutionLost, nil, domain.EvidenceUnknown, domain.ReasonMemberLost)
		x.save(a)
	}
	a := x.mint(job, domain.ExecutionHead, &at)
	a.Member, a.MemberJobID = member, memberJob
	x.save(a)
}

// placementEnded records how the placement ended; lost: the member no longer has the job.
func (x *executions) placementEnded(job *domain.Job, state domain.JobState, lost bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	a := x.open(job.ID)
	if a == nil || a.Role != domain.ExecutionHead {
		return
	}
	if lost {
		a.End(domain.ExecutionLost, nil, domain.EvidenceUnknown, domain.ReasonMemberLost)
	} else {
		now := x.now().UTC()
		a.End(domain.ExecutionStateOf(state), &now, domain.EvidenceMeasured, "")
	}
	x.save(a)
}

// exitTimer is a step process that knows when its command ended (it was found ended, and its
// launcher recorded the time).
type exitTimer interface{ ExitedAt() (time.Time, bool) }

func exitedAt(proc domain.StepProcess) *time.Time {
	if et, ok := proc.(exitTimer); ok {
		if t, ok := et.ExitedAt(); ok {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// admitted is the allocation the job was admitted with. Memory is the claim the scheduler
// holds for it. Device classes are the ones its document, build profile and engine name; a
// main-lane job on the machine's own server uses that server's devices, which nothing here
// names, so they stay unknown. vCPUs are never part of an admission.
func (r *Runner) admitted(job *domain.Job) allocation {
	var al allocation
	gib := 0.0
	if c := r.jobClaim(&job.Spec); c != nil {
		gib = c.GiB
	}
	if job.Spec.IsBuild() {
		gib = float64(job.Spec.Build.MemoryGiB) // the step's hard limit, also without a memory block
	}
	if mib := math.Round(gib * 1024); mib > 0 && mib <= math.MaxInt32 {
		v := int32(mib)
		al.memoryMiB = &v
	}
	classes, known := []string{}, job.Spec.LaneName() != domain.LaneMain
	add := func(c rootdomain.DeviceClass) {
		if s := string(c); !slices.Contains(classes, s) {
			classes = append(classes, s)
		}
	}
	for _, c := range job.Spec.DeviceClasses {
		add(c)
	}
	if prof := r.buildProfile(job); prof != nil {
		for _, c := range prof.Devices {
			add(c)
		}
	}
	if set := r.policy().Engine(job.Spec.Server.Engine); set != nil && !known {
		known = true
		for _, d := range set.Devices {
			host, _, _ := strings.Cut(strings.TrimSpace(d), ":")
			if c := rootdomain.HardwareClassOfPath(host); c != rootdomain.DeviceClassHost {
				add(c)
			}
		}
	}
	if known || len(classes) > 0 {
		slices.Sort(classes)
		al.classes = &classes
	}
	return al
}

// commandKind is what running the step's command is recorded as. A cloud task is queued and
// provisioned by its provider and a "podman run" of an image the machine does not have pulls
// it first: neither can be told apart from the command.
func (r *Runner) commandKind(ctx context.Context, job *domain.Job, cmd *domain.StepCommand) domain.ExecutionPhaseKind {
	if cmd.Remote != nil {
		return domain.PhaseMixed
	}
	if cmd.ContainerName != "" {
		if prof := r.buildProfile(job); prof != nil && prof.Image != "" {
			if id, err := r.mach.ImageID(ctx, prof.Image); err != nil || id == "" {
				return domain.PhaseMixed
			}
		}
	}
	return domain.PhaseCommand
}

// memberReadTimeout bounds a head's reads of its members' records for one answer.
const memberReadTimeout = 5 * time.Second

// ExecutionAttempts lists the executions of a job for whoever may read the job. A head's
// placed job has the head's record of each placement and, where the member answers, the
// member's record of what ran.
func (s *Service) ExecutionAttempts(ctx context.Context, id string) ([]*domain.ExecutionAttempt, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return nil, err
	}
	list, err := s.store.ListExecutions(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ExecutionAttempt, 0, len(list))
	c, cancel := context.WithTimeout(ctx, memberReadTimeout)
	defer cancel()
	for _, a := range list {
		out = append(out, a)
		if a.Role != domain.ExecutionHead || a.MemberJobID == "" || s.runner.head == nil {
			continue
		}
		ran, err := s.runner.head.peers.MemberExecutions(c, a.Member, a.MemberJobID)
		if err != nil {
			s.log.Info("a member's execution attempts could not be read", "job", id, "member", a.Member, "member_job", a.MemberJobID, "error", errText(err))
			if cr := job.Run.Cluster; a.State == domain.ExecutionRunning && cr != nil && cr.Unknown {
				a.End(domain.ExecutionLost, nil, domain.EvidenceUnknown, domain.ReasonMemberUnreachable)
			}
			continue
		}
		for _, m := range ran {
			if m.Role == domain.ExecutionWorker && m.JobID == a.MemberJobID && m.HeadJobID == id &&
				!slices.ContainsFunc(out, func(o *domain.ExecutionAttempt) bool { return o.ID == m.ID }) {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// again starts another execution of a job that goes back to its first step although the
// current one ran some of it already.
func (x *executions) again(job *domain.Job, al allocation) {
	x.mu.Lock()
	a := x.live[job.ID]
	ran := a != nil && slices.ContainsFunc(a.Phases, func(p domain.ExecutionPhase) bool { return p.StepID != "" })
	x.mu.Unlock()
	if ran {
		x.end(job, domain.ExecutionInterrupted)
		x.begin(job, al)
	}
}

// recoverExecution settles the execution of a job an earlier daemon left unfinished with no
// step to take over. cur is the first step that has not ended (-1: none), killed says its
// command was found running and killed, goesOn that the job is taken up again.
func (r *Runner) recoverExecution(work context.Context, job *domain.Job, cur int, killed, goesOn bool) {
	if goesOn && job.Spec.Lease != nil && r.leaseRunsOn(work, job) {
		r.execs.adopt(job)
		return
	}
	// a job whose end was decided, or whose steps all ended, runs nothing again
	again := job.Run.Final == "" && (cur >= 0 || len(job.Run.Steps) == 0)
	r.execs.recovered(job, orphaned{again: again, killed: killed,
		outlives: cur >= 0 && job.Run.Steps[cur].StatusFile != "" && !r.rebooted})
}

// leaseRunsOn says whether what a lease holds the machine for outlived the daemon: its
// worker still runs, or it holds the machine without one.
func (r *Runner) leaseRunsOn(work context.Context, job *domain.Job) bool {
	if job.Spec.Server.Stopped {
		return true
	}
	set := r.policy().Engine(job.Spec.Server.Engine)
	if set == nil || r.rebooted || r.ms.EngineJob != job.ID {
		return false
	}
	active, err := r.mach.EngineActive(work, set.UnitName())
	return err == nil && active
}
