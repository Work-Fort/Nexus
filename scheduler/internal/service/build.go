package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The build lane runs build jobs beside the main lane (README, "Builds"). It is a lane like
// the background one (slots, takeover, pause, cancel, the ledger) with its own run of a job:
// a workspace on the RAM disk, the fetch of the commit, the profile's commands as steps under
// the job's memory claim, and the artifacts kept at the end.

// buildState is the build lane's own state: the workspaces in use.
type buildState struct {
	set   *domain.BuildSettings
	ws    domain.BuildWorkspaces
	fetch domain.SourceFetcher
	// sink uploads a job's declared outputs to its output sink; nil: a job with an output
	// sink fails with output_upload_failed (no sink is configured).
	sink domain.OutputUploader
	// results keeps the cloud builds' files without this machine's disk (nil: on it).
	results domain.CloudResults
	mu      sync.Mutex
	inUse   map[string]string // workspace name -> the job that builds in it
}

func newBuildState(cfg Config, d Deps, _ *Runner) *buildState {
	return &buildState{set: cfg.Policy.Builds, ws: d.Workspaces, fetch: d.Fetcher, sink: d.OutputSink, results: d.CloudResults, inUse: map[string]string{}}
}

// buildSlots is how many builds may run at once (builds.slots); 0 without builds.
func (r *Runner) buildSlots() int {
	if r.policy().Builds == nil {
		return 0
	}
	if n := r.policy().Builds.Slots; n > 0 {
		return n
	}
	return 1
}

// wakeBuilds tells the build lane to look again (a quiet job ended, memory was freed).
func (r *Runner) wakeBuilds() { r.bl.wakeLoop() }

// workspaceKey is the first part of the names of a job's workspaces: profile and repository.
func workspaceKey(b *domain.BuildSpec) string { return b.Profile + "--" + b.RepoKey() }

// acquire gives a build job a workspace: a kept one of the same profile and repository that
// no build uses (its checkout and output make the build incremental), else a new one.
func (bs *buildState) acquire(job *domain.Job) (name string, reused bool, err error) {
	key := workspaceKey(job.Spec.Build)
	list, err := bs.ws.List()
	if err != nil {
		return "", false, err
	}
	bs.mu.Lock()
	defer bs.mu.Unlock()
	have := map[string]bool{}
	for _, w := range list {
		have[w.Name] = true
	}
	if bs.set.KeepWorkspaces {
		for _, w := range list {
			if (w.Name == key || strings.HasPrefix(w.Name, key+".")) && bs.inUse[w.Name] == "" {
				bs.inUse[w.Name] = job.ID
				_ = bs.ws.Touch(w.Name)
				return w.Name, true, nil
			}
		}
	}
	name = key
	for n := 2; have[name] || bs.inUse[name] != ""; n++ {
		name = key + "." + strconv.Itoa(n)
	}
	if err := bs.ws.Make(name); err != nil {
		return "", false, err
	}
	bs.inUse[name] = job.ID
	return name, false, nil
}

// claim takes the workspace a job's record names back for it (a takeover, a resume): false
// when it is gone or another build uses it.
func (bs *buildState) claim(name, job string) bool {
	list, err := bs.ws.List()
	if err != nil {
		return false
	}
	bs.mu.Lock()
	defer bs.mu.Unlock()
	if other := bs.inUse[name]; other != "" && other != job {
		return false
	}
	for _, w := range list {
		if w.Name == name {
			bs.inUse[name] = job
			_ = bs.ws.Touch(name)
			return true
		}
	}
	return false
}

// release ends a job's use of its workspace; the workspace is removed unless keep (and
// builds.keep_workspaces) says to keep it for the next build of its repository.
func (bs *buildState) release(name, job string, keep bool) {
	if name == "" {
		return
	}
	bs.mu.Lock()
	if bs.inUse[name] == job {
		delete(bs.inUse, name)
	}
	bs.mu.Unlock()
	if !keep || !bs.set.KeepWorkspaces {
		_ = bs.ws.Remove(name)
	}
}

// used lists the workspaces builds use now.
func (bs *buildState) used() map[string]string {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	out := make(map[string]string, len(bs.inUse))
	for k, v := range bs.inUse {
		out[k] = v
	}
	return out
}

// buildStartup sees to what an earlier daemon left under the workspace root before any build
// starts: the workspaces of builds that run on are theirs; without keep_workspaces every other
// one is removed.
func (r *Runner) buildStartup(work context.Context) {
	bs := r.builds
	active, _, err := r.store.ListJobs(work, domain.JobFilter{
		States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting}, Lane: domain.LaneBuild, Limit: 50})
	if err != nil {
		r.log.Error("list build jobs", "error", errText(err))
		return
	}
	bs.mu.Lock()
	for _, j := range active {
		if b := j.Run.Build; b != nil && b.Workspace != "" {
			bs.inUse[b.Workspace] = j.ID
		}
	}
	bs.mu.Unlock()
	if bs.set.KeepWorkspaces {
		return
	}
	list, err := bs.ws.List()
	if err != nil {
		r.log.Warn("the build workspaces could not be listed", "error", errText(err))
		return
	}
	used := bs.used()
	for _, w := range list {
		if used[w.Name] == "" {
			r.log.Info("a workspace no build uses is removed", "workspace", w.Name)
			_ = bs.ws.Remove(w.Name)
		}
	}
}

// buildProfile is the profile a build job names, nil when the configuration no longer has it.
func (r *Runner) buildProfile(job *domain.Job) *domain.BuildProfile {
	if r.policy().Builds == nil || job.Spec.Build == nil {
		return nil
	}
	return r.policy().Builds.Profiles[job.Spec.Build.Profile]
}

type containerStepRunner interface {
	RunsStepInContainer() bool
}

// cloudStepRunner is a step runner that brokers cloud pools (steprun.Mux).
type cloudStepRunner interface {
	// CloudTaskName returns the deterministic task name of a job in the pool of a
	// cloud runtime kind, and false when this node does not broker that pool.
	CloudTaskName(runtime, jobID string) (string, bool)
	// CollectCloudOutputs downloads a job's outputs (byte-capped) and unpacks them into dir.
	CollectCloudOutputs(ctx context.Context, runtime, task, dir string) error
	// CleanupCloud removes a task's staged objects.
	CleanupCloud(ctx context.Context, runtime, task string) error
	// StopCloudTask terminates a task.
	StopCloudTask(ctx context.Context, runtime, task string) error
	// CloudMaxConcurrent is how many jobs the pool of a cloud runtime may run at once
	// (0: no cap), and false when this node does not broker the pool.
	CloudMaxConcurrent(runtime string) (int, bool)
}

// cloudProviderRunner is a step runner that knows the provider of each pool it brokers.
type cloudProviderRunner interface {
	// CloudProvider returns the provider of the pool of a cloud runtime kind ("" when
	// this node does not broker the pool).
	CloudProvider(runtime string) string
}

// setRemote records the cloud task a job's step is about to submit in run.build.remote: a
// new task starts a fresh remote object; the same task keeps what was learnt about it.
func (r *Runner) setRemote(job *domain.Job, runtime, task string) {
	b := job.Run.Build
	if b.Remote != nil && b.Remote.TaskName == task {
		return
	}
	rem := &domain.JobRemote{Pool: rootdomain.RuntimeKind(runtime).CloudPool(), TaskName: task}
	if pr, ok := r.steps.(cloudProviderRunner); ok {
		rem.Provider = pr.CloudProvider(runtime)
	}
	b.Remote = rem
}

// cloudPoolOf is the cloud pool a build job's profile runs in, "" for a local job.
func (r *Runner) cloudPoolOf(job *domain.Job) string {
	if job == nil || !job.Spec.IsBuild() {
		return ""
	}
	prof := r.buildProfile(job)
	if prof == nil {
		return ""
	}
	return rootdomain.RuntimeKind(prof.Runtime).CloudPool()
}

// cloudAdmits says whether a cloud job may start now: its pool is brokered here and has
// a free slot. A job that may not waits pending with a visible reason.
func (r *Runner) cloudAdmits(b *backgroundLane, job *domain.Job, pool string) bool {
	runtime := string(rootdomain.CloudRuntimeKind(pool))
	cr, ok := r.steps.(cloudStepRunner)
	if !ok {
		r.holds.set(job.ID, "waiting: cloud_pool_not_brokered: no cloud pool is brokered by this node", r.now())
		return false
	}
	maxN, ok := cr.CloudMaxConcurrent(runtime)
	if !ok {
		r.holds.set(job.ID, "waiting: cloud_pool_not_brokered: pool "+pool+" is not brokered by this node", r.now())
		return false
	}
	if maxN > 0 && b.cloudCount(pool) >= maxN {
		r.holds.set(job.ID, fmt.Sprintf("waiting: pool %s runs %d of %d jobs", pool, maxN, maxN), r.now())
		return false
	}
	return true
}

// Fixed in-task paths of a cloud job (design 7.4).
const (
	cloudWorkspace = "/nexus/work"
	cloudArtifacts = "/nexus/artifacts"
)

// cloudBuildCommand fills cmd for a step of a profile whose runtime is a cloud pool:
// the whole job's plan rides along, as one task runs every step. It refuses a pool
// this node does not broker.
func (r *Runner) cloudBuildCommand(job *domain.Job, i int, prof *domain.BuildProfile, cmd *domain.StepCommand) error {
	cr, ok := r.steps.(cloudStepRunner)
	if !ok {
		return reasonError{reason: domain.CodeCloudPoolNotBrokered, msg: fmt.Sprintf("runtime %q: no cloud pool is brokered by this node", prof.Runtime)}
	}
	if _, ok := cr.CloudTaskName(prof.Runtime, job.ID); !ok {
		return reasonError{reason: domain.CodeCloudPoolNotBrokered, msg: fmt.Sprintf("runtime %q: the pool is not brokered by this node", prof.Runtime)}
	}
	task := r.cloudTask(cr, prof.Runtime, job)
	vals := domain.BuildValues(job.Spec.Build, cloudWorkspace, job.Run.Build.Commit, cloudArtifacts)
	env := map[string]string{}
	for k, v := range prof.Env {
		env[k] = domain.ExpandBuild(v, vals)
	}
	timeout := time.Duration(prof.TimeoutMin) * time.Minute
	globs := make([]string, 0, len(prof.Artifacts))
	for _, g := range prof.Artifacts {
		globs = append(globs, domain.ExpandBuild(g, vals))
	}
	plan := &domain.RemotePlan{
		TaskName:      task,
		Env:           env,
		ArtifactGlobs: globs,
		MaxFileBytes:  int64(prof.MaxArtifactMiB) << 20,
		MaxTotalBytes: int64(prof.MaxJobArtifactsMiB) << 20,
		Timeout:       timeout,
		SourceDir:     r.cloudSourceDir(job),
		StageDir:      r.cloudStageDir(job),
	}
	if r.builds.results != nil {
		plan.Source, plan.SourceDir, plan.StageDir = job.Run.Build.CloudSource, "", ""
	}
	if job.Spec.Build.MemoryGiB > 0 {
		plan.MemoryBytes = int64(job.Spec.Build.MemoryGiB) << 30
	}
	for _, d := range prof.Devices {
		if d == rootdomain.DeviceClassGPU {
			plan.GPUs = 1
		}
	}
	for _, st := range prof.Steps {
		argv := make([]string, 0, len(st.Argv))
		for _, a := range st.Argv {
			argv = append(argv, domain.ExpandBuild(a, vals))
		}
		plan.Steps = append(plan.Steps, domain.RemoteStep{Name: st.Name, Argv: argv, Timeout: timeout})
	}
	// i counts the job's steps (step 0 fetches the source on the node); the task's
	// steps are the profile's, found by name.
	k := -1
	name := domain.BuildStepName(&job.Spec, i)
	for n := range plan.Steps {
		if plan.Steps[n].Name == name {
			k = n
		}
	}
	if k < 0 {
		return errBuildProfileGone
	}
	cmd.Argv = plan.Steps[k].Argv
	cmd.Env = env
	cmd.Dir = cloudWorkspace
	cmd.Image = prof.Image
	cmd.Runtime = prof.Runtime
	cmd.JobID = job.ID
	cmd.StepIndex = k
	cmd.Remote = plan
	return nil
}

// cloudStageDir is a cloud job's directory on disk under its results (design 7.7): the
// source checkout to stage (src), the spooled archives and the downloaded outputs (out).
// A cloud job takes no RAM-disk workspace: nobody claimed that memory for it.
func (r *Runner) cloudStageDir(job *domain.Job) string {
	return filepath.Join(r.jobDir(job.ID), "stage")
}

// dropCheckout removes the source a cloud job was given and what its outputs were unpacked in.
func (r *Runner) dropCheckout(work context.Context, runtime string, job *domain.Job) {
	if r.builds.results == nil {
		_ = os.RemoveAll(r.cloudStageDir(job))
		return
	}
	ctx, cancel := context.WithTimeout(work, cloudEndTimeout)
	defer cancel()
	if err := r.builds.results.DropCloudSource(ctx, runtime, job.ID); err != nil {
		r.log.Warn("cloud job's source not deleted", "job", job.ID, "error", errText(err))
	}
}

// EndedCloudJob tells the cloud runtime of a job that has ended; false when it has not, or is
// no cloud job.
func (s *Service) EndedCloudJob(ctx context.Context, id string) (runtime string, ok bool) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil || !job.State.Terminal() {
		return "", false
	}
	prof := s.runner.buildProfile(job)
	if prof == nil || !rootdomain.RuntimeKind(prof.Runtime).IsCloud() {
		return "", false
	}
	return prof.Runtime, true
}

// hasCheckout reports whether the source of a cloud job whose commit was fetched is still there.
func (r *Runner) hasCheckout(job *domain.Job) bool {
	if r.builds.results != nil {
		return job.Run.Build.CloudSource != nil
	}
	_, err := os.Stat(r.cloudSourceDir(job))
	return err == nil
}

// cloudSourceDir is where a cloud job's commit is checked out, on disk.
func (r *Runner) cloudSourceDir(job *domain.Job) string {
	return filepath.Join(r.cloudStageDir(job), "src")
}

// buildSourceDir is where a build job's commit is checked out: its RAM-disk workspace,
// or for a cloud job its stage directory on disk.
func (r *Runner) buildSourceDir(job *domain.Job) string {
	if prof := r.buildProfile(job); prof != nil && rootdomain.RuntimeKind(prof.Runtime).IsCloud() {
		return r.cloudSourceDir(job)
	}
	return r.builds.ws.Path(job.Run.Build.Workspace)
}

// errBuildProfileGone: the build profile or the step a build job runs is no longer configured.
var errBuildProfileGone = errors.New("the build profile or its step is no longer in the configuration")

// buildCommand fills in a build step's command: the profile's argv (behind its wrapper or
// container image), the workspace as its directory, the profile's environment, and the claim
// and the weights as the unit's properties. errBuildProfileGone when the profile or the step
// is gone; another error when the host cannot give the profile's devices or capabilities.
func (r *Runner) buildCommand(ctx context.Context, job *domain.Job, i int, cmd *domain.StepCommand) error {
	prof := r.buildProfile(job)
	name := domain.BuildStepName(&job.Spec, i)
	if prof == nil || job.Run.Build == nil {
		return errBuildProfileGone
	}
	cloud := rootdomain.RuntimeKind(prof.Runtime).IsCloud()
	if !cloud && job.Run.Build.Workspace == "" {
		return errBuildProfileGone
	}
	var step *domain.BuildStep
	for k := range prof.Steps {
		if prof.Steps[k].Name == name {
			step = &prof.Steps[k]
		}
	}
	if step == nil {
		return errBuildProfileGone
	}
	if cloud {
		return r.cloudBuildCommand(job, i, prof, cmd)
	}
	ws := r.builds.ws.Path(job.Run.Build.Workspace)
	vals := domain.BuildValues(job.Spec.Build, ws, job.Run.Build.Commit, filepath.Join(r.jobDir(job.ID), domain.ArtifactsDir))
	stepArgv := make([]string, 0, len(step.Argv))
	for _, a := range step.Argv {
		stepArgv = append(stepArgv, domain.ExpandBuild(a, vals))
	}
	env := map[string]string{}
	for k, v := range prof.Env {
		env[k] = domain.ExpandBuild(v, vals)
	}
	vols := make([]string, 0, len(prof.Volumes))
	for _, v := range prof.Volumes {
		vols = append(vols, domain.ExpandBuild(v, vals))
	}
	if err := r.buildsBoot.Load().CheckLaunchVolumes(prof.Name, vols); err != nil {
		return err
	}

	argv := make([]string, 0, len(prof.Wrapper)+len(stepArgv))
	if len(prof.Wrapper) > 0 {
		argv = append(argv, prof.Wrapper...)
		argv = append(argv, stepArgv...)
	} else if prof.Image != "" {
		cmd.Image = prof.Image
		cmd.Runtime = prof.Runtime
		cmd.Volumes = vols
		cmd.DeviceClasses = append([]rootdomain.DeviceClass(nil), prof.Devices...)
		cmd.Capabilities = append([]string(nil), prof.Capabilities...)
		cmd.Network = rootdomain.NetworkMode(prof.Network)
		if job.Spec.Build.MemoryGiB > 0 {
			cmd.MemoryBytes = int64(job.Spec.Build.MemoryGiB) << 30
		}
		inContainer := false
		if csr, ok := r.steps.(containerStepRunner); ok && csr.RunsStepInContainer() {
			inContainer = true
		}
		podman := prof.Runtime == "" || strings.EqualFold(prof.Runtime, "podman")
		ctrd := strings.EqualFold(prof.Runtime, "containerd") || strings.EqualFold(prof.Runtime, "kata")
		switch {
		case !podman && !ctrd:
			// fail closed: a runtime this code does not know never falls through to the host
			return fmt.Errorf("build profile %q: unknown runtime %q (podman, containerd or kata)", prof.Name, prof.Runtime)
		case ctrd && !inContainer:
			// fail closed: without container step launch the step would run on the host
			return fmt.Errorf("build profile %q: runtime %s needs runner.step_launch: container; the step is not run on the host", prof.Name, prof.Runtime)
		}
		if !inContainer {
			devArgs, err := r.podmanDeviceArgs(ctx, prof)
			if err != nil {
				return err
			}
			cname := buildContainerName(job.ID, i)
			cmd.ContainerName = cname
			podArgs := make([]string, 0, 24+len(vols)*2+len(env)*2+len(devArgs)+len(stepArgv))
			// --replace: a run of the step again (a retry, a resume, a restart) takes over the
			// name of a container an earlier run of it left
			podArgs = append(podArgs, "podman", "run", "--rm", "-i", "--replace", "--name", cname,
				"-l", "nexus.job="+job.ID, "-l", "nexus.step="+name, "-v", ws+":"+ws, "-w", ws)
			if gib := job.Spec.Build.MemoryGiB; gib > 0 {
				// rootless Podman runs the container in a scope of its own, outside the unit's
				// MemoryMax: the claim is the container's limit too, with no swap
				podArgs = append(podArgs, "--memory", strconv.Itoa(gib)+"g", "--memory-swap", strconv.Itoa(gib)+"g")
			}
			podArgs = append(podArgs, devArgs...)
			if prof.Network == string(rootdomain.NetworkNone) {
				podArgs = append(podArgs, "--network=none")
			}
			for _, v := range vols {
				podArgs = append(podArgs, "-v", v)
			}
			envKeys := make([]string, 0, len(env))
			for k := range env {
				envKeys = append(envKeys, k)
			}
			sort.Strings(envKeys)
			for _, k := range envKeys {
				podArgs = append(podArgs, "-e", k+"="+env[k])
			}
			podArgs = append(podArgs, prof.Image)
			podArgs = append(podArgs, stepArgv...)
			if strings.EqualFold(prof.Isolation, "sandbox") {
				selfExe, exeErr := os.Executable()
				if exeErr != nil || selfExe == "" {
					selfExe = "nexus"
				}
				argv = append(argv, selfExe, "_podman-sandbox")
				for _, a := range prof.Allow {
					expanded := strings.TrimSpace(domain.ExpandBuild(a, vals))
					if expanded != "" {
						argv = append(argv, "--allow", expanded)
					}
				}
				argv = append(argv, "--")
			}
			argv = append(argv, podArgs...)
		} else {
			// the container step runner starts the image itself
			argv = append(argv, stepArgv...)
		}
	} else {
		argv = append(argv, stepArgv...)
	}

	cmd.Argv, cmd.Dir, cmd.Env = argv, ws, env
	cmd.Properties = []string{
		fmt.Sprintf("MemoryMax=%dG", job.Spec.Build.MemoryGiB), "MemorySwapMax=0",
		"CPUWeight=" + prof.CPUWeight, "IOWeight=" + strconv.Itoa(prof.IOWeight),
	}
	return nil
}

// buildContainerName is the Podman container name of a build job's step i: the same for every
// run of the step, so a later run (or a daemon after a restart) finds the container again.
func buildContainerName(jobID string, i int) string {
	var b strings.Builder
	for _, c := range jobID {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	return fmt.Sprintf("nexus-step-%s-%d", b.String(), i)
}

// podmanDeviceArgs are the "podman run" arguments that give the container the profile's device
// classes, after checking the host has the profile's capabilities: --device for each CDI name
// (nvidia.com/gpu=all) and each raw device node (/dev/kfd, /dev/dri/renderD128), with the
// caller's supplementary groups kept for the raw nodes. None when the profile asks for nothing.
func (r *Runner) podmanDeviceArgs(ctx context.Context, prof *domain.BuildProfile) ([]string, error) {
	if len(prof.Devices) == 0 && len(prof.Capabilities) == 0 {
		return nil, nil
	}
	if r.inv == nil {
		return nil, errors.New("the host inventory is unavailable to give the profile's devices and capabilities")
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	inv, err := r.inv.Probe(pctx)
	if err != nil {
		return nil, fmt.Errorf("probe the host inventory: %w", err)
	}
	spec, err := inv.ResolveSpec(rootdomain.WorkloadSpec{DeviceClasses: prof.Devices, RequiredCapabilities: prof.Capabilities})
	if err != nil {
		return nil, err
	}
	var args []string
	raw := false
	for _, d := range spec.Devices {
		if rootdomain.IsCDIDevice(d.HostPath) {
			args = append(args, "--device", d.HostPath)
			continue
		}
		raw = true
		dst, perms := d.ContainerPath, d.Permissions
		if dst == "" {
			dst = d.HostPath
		}
		if perms == "" {
			perms = "rwm"
		}
		args = append(args, "--device", d.HostPath+":"+dst+":"+perms)
	}
	if raw {
		args = append(args, "--group-add", "keep-groups")
	}
	return args, nil
}

// oomKilled reports whether a finished step was killed for passing its memory limit.
// cloudTask is the task name of a cloud job: the stored one, else the deterministic one.
func (r *Runner) cloudTask(cr cloudStepRunner, runtime string, job *domain.Job) string {
	if job.Run.Build != nil && job.Run.Build.CloudTask != "" {
		return job.Run.Build.CloudTask
	}
	task, _ := cr.CloudTaskName(runtime, job.ID)
	return task
}

// cloudCleanup deletes a cloud job's staged objects, best effort.
func (r *Runner) cloudCleanup(work context.Context, runtime, task, jobID string) {
	cr, ok := r.steps.(cloudStepRunner)
	if !ok {
		return
	}
	if err := cr.CleanupCloud(work, runtime, task); err != nil {
		r.log.Warn("cloud job's staged objects not deleted", "job", jobID, "error", errText(err))
	}
}

// cloudGiveUp ends what a cloud step that failed to start may have left: the task, queued
// or running, is terminated (7.10 guard 4) and the staged objects go.
func (r *Runner) cloudGiveUp(work context.Context, job *domain.Job, cmd domain.StepCommand) {
	if cmd.Remote == nil {
		return
	}
	r.cloudEnd(work, cmd.Runtime, job)
}

// cloudEnd ends a cloud job that will not be done: its tasks are terminated in any state
// (a cancel between steps, a failed start, a recovery that gives up), then its staged
// objects are deleted. Best effort, bounded by cloudEndTimeout.
func (r *Runner) cloudEnd(work context.Context, runtime string, job *domain.Job) {
	ctx, cancel := context.WithTimeout(work, cloudEndTimeout)
	defer cancel()
	if t, ok := r.steps.(interface {
		TerminateCloud(ctx context.Context, runtime, jobID string, units []string) error
	}); ok {
		var units []string // units and task names
		if job.Run.Build != nil && job.Run.Build.CloudTask != "" {
			units = append(units, job.Run.Build.CloudTask)
		}
		for i := range job.Run.Steps {
			if u := job.Run.Steps[i].Unit; domain.IsCloudStepUnit(u) {
				units = append(units, u)
			}
		}
		if err := t.TerminateCloud(ctx, runtime, job.ID, units); err != nil {
			r.log.Warn("cloud job's task not terminated", "job", job.ID, "error", errText(err))
		}
	}
	if cr, ok := r.steps.(cloudStepRunner); ok {
		r.cloudCleanup(ctx, runtime, r.cloudTask(cr, runtime, job), job.ID)
	}
}

// cloudEndTimeout bounds how long ending a cloud job waits on the provider.
const cloudEndTimeout = 2 * time.Minute

// stepReason is the machine-readable reason a done step process ended with, "" for none.
func stepReason(proc domain.StepProcess) string {
	if rr, ok := proc.(domain.ReasonReporter); ok {
		return rr.Reason()
	}
	return ""
}

// stepDetail is the free-text cause a done step process ended with, "" for none.
func stepDetail(proc domain.StepProcess) string {
	if dr, ok := proc.(domain.DetailReporter); ok {
		return dr.Detail()
	}
	return ""
}

func oomKilled(proc domain.StepProcess) bool {
	o, ok := proc.(domain.OOMReporter)
	return ok && o.OOMKilled()
}

// runBuild takes one build job from its start to its end state: the workspace, the fetch,
// the profile's commands, the artifacts.
func (r *Runner) runBuild(ctx, work context.Context, b *backgroundLane, job *domain.Job, run *bgRun, att *attachment, mode bgMode) error {
	sig := b.sig(run)
	if mode == bgNew {
		now := r.now().UTC()
		job.StartedAt, job.Error, job.FinishedAt = &now, "", nil
		job.Run = domain.RunRecord{Results: r.jobDir(job.ID), Build: &domain.BuildRun{}}
		if prof := r.buildProfile(job); prof != nil {
			job.Run.Build.Runtime = prof.Runtime
		}
		for i, s := range job.Spec.Steps {
			job.Run.Steps = append(job.Run.Steps, domain.StepResult{Name: domain.StepName(i, s), Tool: s.Tool})
		}
		if err := r.store.UpdateJob(work, job); err != nil {
			return err
		}
	}
	if job.Run.Build == nil {
		job.Run.Build = &domain.BuildRun{}
	}
	sig.setCurrent(job.ID, domain.JobRunning.String(), "")
	if att == nil {
		if err := r.fsm.fire(work, job.ID, domain.TriggerInstalled); err != nil {
			return err
		}
		body := map[string]any{"job": job.ID, "owner": job.Owner, "priority": job.Priority, "steps": len(job.Spec.Steps),
			"lane": domain.LaneBuild, "resumed": mode != bgNew, "claim_gib": job.Spec.Build.MemoryGiB}
		title := "job started "
		if mode == bgResumed {
			title = "job resumed "
		}
		r.notify(work, job.Spec.Notify.Topic, title+job.ID, body, 3)
	}
	r.log.Info("build running", "job", job.ID, "owner", job.Owner, "profile", job.Spec.Build.Profile, "mode", mode)
	if att != nil {
		r.ledJob(job, domain.UsageStep, att.step)
		r.execs.reattach(job, r.admitted(job), att.step, !att.finished, exitedAt(att.proc))
		if run.pool == "" {
			r.led.TakenOver(work, r.led.slotLaneOf(b.lane, run.slot), job.ID, !att.finished)
		}
	} else {
		r.ledJob(job, domain.UsageSetup, -1)
		r.execs.begin(job, r.admitted(job))
		r.execs.enter(job, domain.PhaseSetup, -1)
	}

	fail := func(code, detail string) error {
		for i := range job.Run.Steps {
			if !job.Run.Steps[i].Final() {
				job.Run.Steps[i].Outcome = domain.OutcomeSkipped
			}
		}
		job.Run.ErrorDetail = detail
		r.builds.release(job.Run.Build.Workspace, job.ID, false)
		return r.finish(work, job, domain.JobFailed, code, false)
	}
	if r.buildProfile(job) == nil {
		return fail(domain.CodeBuildProfileGone, "the build profile "+job.Spec.Build.Profile+" is no longer in the configuration")
	}
	cloudRuntime := r.buildProfile(job).Runtime
	if !rootdomain.RuntimeKind(cloudRuntime).IsCloud() {
		cloudRuntime = ""
	}
	// keepStaged: collecting a cloud job's outputs failed with cloud_staging; its task has
	// ended and the staged outputs are kept for a retry (design 7.10 row 10).
	keepStaged := false
	if cloudRuntime != "" {
		// A cloud job's task is terminated and its staged objects go once it has ended any
		// way but done (a done job's outputs are collected, then deleted, in
		// collectArtifacts): failed, cancelled or timed out (design 7.10). A cloud_staging
		// a step reported while the task still ran ends it too.
		defer func() {
			if job.Run.Final != "" && job.Run.Final != domain.JobDone.String() && !keepStaged {
				r.cloudEnd(work, cloudRuntime, job)
			}
			if job.Run.Final != "" { // the checkout is only needed while the job runs
				r.dropCheckout(work, cloudRuntime, job)
			}
		}()
	}
	// a cloud job's workspace only holds the source to stage: it needs no RAM disk (7.7)
	if ram, err := r.builds.ws.IsRAM(); cloudRuntime == "" && (err != nil || !ram) {
		return fail(domain.CodeWorkspaceNotRAM, "builds.workspace_root is not on a RAM disk (tmpfs)")
	}
	// A cloud job checks out on disk under its results (no workspace); one whose checkout is
	// gone before its task was submitted starts again with the fetch.
	if cloudRuntime != "" && att == nil && job.Run.Build.Commit != "" {
		if !r.hasCheckout(job) && !cloudTaskSubmitted(job) {
			r.log.Info("the cloud build's checkout is gone; it starts again with the fetch", "job", job.ID)
			r.execs.again(job, r.admitted(job))
			for i := range job.Run.Steps {
				job.Run.Steps[i] = domain.StepResult{Name: job.Run.Steps[i].Name, Tool: job.Run.Steps[i].Tool}
			}
			job.Run.Build.Commit, job.Run.Build.CloudSource, job.Run.SinkReceipt = "", nil, nil
			_ = r.store.UpdateJob(work, job)
		}
	}
	// The workspace: the one the record names when it is still there and free (a takeover, a
	// resume), else a kept or new one; a build that lost its workspace starts again with the
	// fetch.
	ws := job.Run.Build.Workspace
	if cloudRuntime != "" {
		// no RAM-disk workspace for a cloud job
	} else if ws == "" || !r.builds.claim(ws, job.ID) {
		name, reused, err := r.builds.acquire(job)
		if err != nil {
			r.log.Error("no workspace for the build", "job", job.ID, "error", errText(err))
			return fail(domain.CodeWorkspaceNotRAM, "no workspace could be made under builds.workspace_root")
		}
		if ws != "" && att == nil {
			r.log.Info("the build's workspace is gone; it starts again with the fetch", "job", job.ID)
			r.execs.again(job, r.admitted(job))
			for i := range job.Run.Steps {
				job.Run.Steps[i] = domain.StepResult{Name: job.Run.Steps[i].Name, Tool: job.Run.Steps[i].Tool}
			}
			job.Run.Build.Commit, job.Run.SinkReceipt = "", nil
		}
		job.Run.Build.Workspace, job.Run.Build.Reused = name, reused
		_ = r.store.UpdateJob(work, job)
	}
	defer func() {
		if job.Run.Final == "" { // paused, yielded, left running: the workspace stays as it is
			r.builds.mu.Lock()
			if r.builds.inUse[job.Run.Build.Workspace] == job.ID {
				delete(r.builds.inUse, job.Run.Build.Workspace)
			}
			r.builds.mu.Unlock()
		}
	}()

attempt:
	stopped := ""
	for i := range job.Run.Steps {
		rec := &job.Run.Steps[i]
		if rec.Final() {
			continue
		}
		if stopped != "" {
			rec.Outcome = domain.OutcomeSkipped
			continue
		}
		if i == 0 {
			outcome := r.buildFetch(ctx, work, job, sig)
			_ = r.store.UpdateJob(work, job)
			switch outcome {
			case domain.OutcomeInterrupted:
				return nil
			case domain.OutcomeOK:
			case domain.OutcomeCancelled:
				stopped = domain.OutcomeCancelled
			default:
				stopped = domain.CodeBuildFetch
			}
			// a pause asked during the fetch lands when it ends, before a command starts
			if req := r.pauseRequest(work, job); req != nil && stopped == "" {
				return r.pauseJob(work, job, -1)
			}
			continue
		}
		var taken domain.StepProcess
		if att != nil && att.step == i {
			taken = att.proc
		}
		clock := newJobClock(job, r.now())
		outcome := r.runStep(ctx, work, job, i, clock, taken, sig)
		job.Run.RanSeconds += r.now().Sub(clock.began).Seconds()
		_ = r.store.UpdateJob(work, job)
		switch outcome {
		case outcomeLeft, domain.OutcomeInterrupted:
			return nil
		case domain.OutcomePaused:
			return r.pauseJob(work, job, i)
		case domain.OutcomeGuard, domain.OutcomeGuardRead, domain.OutcomeTimeout, domain.OutcomeCancelled:
			stopped = outcome
		}
		if domain.IsCloudCode(rec.Error) {
			stopped = rec.Error // the cloud task is gone or never ran: the later steps do not run
		}
		switch rec.Error {
		case domain.CodeClaimExceeded, domain.CodeBuildProfileGone:
			stopped = rec.Error
		}
		if (rec.Outcome == domain.OutcomeFailed || rec.Outcome == domain.OutcomeSpawnFailed) && stopped == "" {
			// a failed command ends the build, and so does one that could not be started
			// (a profile the machine cannot run): the build never ends done without it
			stopped = domain.CodeStepFailed
		}
		if req := r.pauseRequest(work, job); req != nil && stopped == "" && i+1 < len(job.Run.Steps) {
			return r.pauseJob(work, job, -1)
		}
	}
	if cloudRuntime != "" && domain.RetryableCloud(stopped) {
		// a fresh attempt under a new task name, while the profile's retries remain
		switch r.cloudRetry(ctx, work, job, sig, cloudRuntime, stopped, true) {
		case retryAgain:
			r.execs.begin(job, r.admitted(job)) // a fresh task is an execution of its own
			goto attempt
		case retryStopped:
			return nil // the daemon stops: the job stays running and the next start goes on
		case retryCancelled:
			stopped = domain.OutcomeCancelled
			for i := range job.Run.Steps {
				if !job.Run.Steps[i].Final() {
					job.Run.Steps[i].Outcome = domain.OutcomeSkipped
				}
			}
		}
	}
	if err := r.fsm.fire(work, job.ID, domain.TriggerCollect); err != nil {
		return err
	}
	sig.setCurrent(job.ID, domain.JobCollecting.String(), "")
	r.ledJob(job, domain.UsageCollect, -1)
	r.execs.enter(job, domain.PhaseCollect, -1)
	final, code := domain.JobDone, ""
	switch {
	case stopped == domain.OutcomeCancelled:
		final, code = domain.JobCancelled, domain.CodeCancelled
	case stopped != "":
		final, code = domain.JobFailed, stopped
	case !stepsSucceeded(job):
		// a step failed before a stop that left its end unrecorded: the build never ends
		// done, and its outputs are never uploaded
		final, code = domain.JobFailed, domain.CodeStepFailed
	case job.Run.SinkReceipt != nil:
		// taken up again after the sink accepted the outputs: the receipt stands
	default:
		for {
			err := r.collectAgain(work, job)
			if err == nil {
				break
			}
			final, code = domain.JobFailed, domain.CodeArtifactsFailed
			if reason := domain.ReasonOf(err); domain.IsCloudCode(reason) {
				code = reason // cloud_staging: the staged outputs are kept for a retry (design 10)
			}
			keepStaged = code == domain.CodeCloudStaging
			job.Run.ErrorDetail = "the artifacts could not be kept: " + err.Error()
			if !keepStaged {
				break
			}
			// The task has ended done and its outputs stay in the store: the download is
			// tried again, without running the task again.
			// A stop of the daemon meanwhile ends the job with cloud_staging, as without a retry.
			detail := job.Run.ErrorDetail
			v := r.cloudRetry(ctx, work, job, sig, cloudRuntime, code, false)
			if v != retryAgain {
				job.Run.ErrorDetail = detail
				if v == retryCancelled {
					final, code, keepStaged = domain.JobCancelled, domain.CodeCancelled, false
				}
				break
			}
			final, code, keepStaged = domain.JobDone, "", false
			job.Run.ErrorDetail = ""
			r.execs.enter(job, domain.PhaseCollect, -1)
		}
		if final == domain.JobDone && job.Spec.OutputSink != nil {
			detail, stopped := r.uploadOutputs(ctx, work, job)
			if stopped {
				return nil // the daemon stops: the job is taken up again and uploads again
			}
			if detail != "" {
				final, code = domain.JobFailed, domain.CodeOutputUploadFailed
				job.Run.ErrorDetail = detail
			}
		}
	}
	r.builds.release(job.Run.Build.Workspace, job.ID, job.Run.Build.Commit != "")
	err := r.finish(work, job, final, code, false)
	r.sweepArtifacts(work) // the new artifacts may put all of them over max_artifacts_gib
	return err
}

// Verdicts of cloudRetry.
const (
	retryNo        = iota // no retries left (or none apply): the job ends with its code
	retryAgain            // the next attempt starts now
	retryCancelled        // the job was cancelled before the next attempt
	retryStopped          // the daemon stops during the backoff
)

// cloudRetry decides whether a cloud build that ended with the retryable cloud code code
// gets another attempt (design section 10): only on a node that runs the job for itself (a
// job a cluster head placed is placed again by the head, which counts the retries), only
// while the profile's retries remain, never after a cancel. The ended attempt is recorded
// in the job, then the backoff is waited. With fresh, the ended attempt's task is
// terminated and its staged objects deleted, and the next attempt runs every step after
// the fetch again under a new task name (and so a new staging prefix), so the old task
// can never be adopted; without, only the collection of the outputs is tried again.
func (r *Runner) cloudRetry(ctx, work context.Context, job *domain.Job, sig laneSig, runtime, code string, fresh bool) int {
	prof := r.buildProfile(job)
	if prof == nil || job.Spec.PlacedBy != nil || len(job.Run.Build.CloudAttempts) >= prof.Retries {
		return retryNo
	}
	if j, err := r.store.GetJob(work, job.ID); err == nil && j.CancelRequested {
		return retryCancelled
	}
	now := r.now().UTC()
	b := job.Run.Build
	b.CloudAttempts = append(b.CloudAttempts, domain.CloudAttempt{Task: b.CloudTask, Code: code, Detail: job.Run.ErrorDetail, EndedAt: &now})
	n := len(b.CloudAttempts) + 1
	r.log.Warn("cloud build retried", "job", job.ID, "code", code, "attempt", n, "of", prof.Retries+1, "fresh_task", fresh)
	r.execs.leave(job) // the backoff is nobody's work
	if fresh {
		r.execs.end(job, domain.ExecutionFailed)
		r.cloudEnd(work, runtime, job)
		base := b.CloudTask
		if cr, ok := r.steps.(cloudStepRunner); ok {
			base, _ = cr.CloudTaskName(runtime, job.ID)
		}
		b.CloudTask = domain.CloudAttemptTask(base, n)
		for i := 1; i < len(job.Run.Steps); i++ { // step 0, the fetch, stays: the checkout is kept
			job.Run.Steps[i] = domain.StepResult{Name: job.Run.Steps[i].Name, Tool: job.Run.Steps[i].Tool}
		}
	}
	job.Run.ErrorDetail = ""
	if err := r.store.UpdateJob(work, job); err != nil {
		r.log.Error("cloud build retry not stored", "job", job.ID, "error", err)
	}
	backoff := r.cfg.CloudRetryBackoff
	if backoff <= 0 {
		backoff = 30 * time.Second
	}
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	tick := time.NewTicker(min(backoff, time.Second))
	defer tick.Stop()
	for {
		select {
		case id := <-sig.cancel:
			if id == job.ID {
				return retryCancelled
			}
		case <-ctx.Done():
			return retryStopped
		case <-tick.C:
			// a cancel whose signal was dropped is still stored
			if j, err := r.store.GetJob(work, job.ID); err == nil && j.CancelRequested {
				return retryCancelled
			}
		case <-timer.C:
			if j, err := r.store.GetJob(work, job.ID); err == nil && j.CancelRequested {
				return retryCancelled
			}
			return retryAgain
		}
	}
}

// buildFetch runs the fetch step: the commit into the workspace, git's output in the step's
// log. It returns the step's outcome.
func (r *Runner) buildFetch(ctx, work context.Context, job *domain.Job, sig laneSig) string {
	rec := &job.Run.Steps[0]
	dir := r.jobDir(job.ID)
	now := time.Now().UTC()
	rec.Out, rec.Log, rec.StartedAt, rec.Outcome, rec.Exit, rec.FinishedAt = filepath.Join(dir, rec.Name), filepath.Join(dir, rec.Name+".log"), &now, domain.OutcomeRunning, nil, nil
	_ = r.store.UpdateJob(work, job)
	sig.setCurrent(job.ID, domain.JobRunning.String(), rec.Name)
	r.ledJob(job, domain.UsageStep, 0)
	r.execs.enter(job, domain.PhaseSetup, 0)
	if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
		end := time.Now().UTC()
		rec.Outcome, rec.FinishedAt = domain.OutcomeCancelled, &end
		return rec.Outcome
	}
	r.execs.enter(job, domain.PhaseFetch, 0)
	defer r.execs.leave(job)
	limit := time.Duration(job.Spec.Guards.StepTimeoutMin * float64(time.Minute))
	fctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cancelled := make(chan struct{})
	go func() {
		select {
		case id := <-sig.cancel:
			if id == job.ID {
				close(cancelled)
				cancel()
			}
		case <-fctx.Done():
		}
	}()
	b := job.Spec.Build
	req := domain.FetchRequest{Dir: r.buildSourceDir(job), URL: b.URL, Ref: b.Ref, AllowLocal: b.FromRepos(), LogPath: rec.Log}
	var commit string
	var err error
	if prof := r.buildProfile(job); r.builds.results != nil && prof != nil {
		var src domain.CloudSource
		if commit, src, err = r.builds.results.FetchCloudSource(fctx, prof.Runtime, job.ID, rec.Name, req); err == nil {
			job.Run.Build.CloudSource = &src
		}
	} else {
		commit, err = r.builds.fetch.Fetch(fctx, req)
	}
	end := time.Now().UTC()
	rec.FinishedAt = &end
	code := 0
	switch {
	case err == nil:
		job.Run.Build.Commit = commit
		rec.Outcome = domain.OutcomeOK
	case isClosed(cancelled):
		rec.Outcome = domain.OutcomeCancelled
	case ctx.Err() != nil:
		rec.Outcome, rec.FinishedAt = domain.OutcomeInterrupted, nil // the next start fetches again
		return rec.Outcome
	default:
		code = 1
		rec.Outcome, rec.Error = domain.OutcomeFailed, domain.CodeBuildFetch
		job.Run.ErrorDetail = "the commit could not be fetched (the fetch step's log has git's output)"
		if fctx.Err() != nil {
			job.Run.ErrorDetail = fmt.Sprintf("the fetch did not end within the build's %g min", job.Spec.Guards.StepTimeoutMin)
		}
		r.log.Warn("build fetch failed", "job", job.ID)
	}
	rec.Exit = &code
	r.log.Info("step finished", "job", job.ID, "step", rec.Name, "outcome", rec.Outcome)
	return rec.Outcome
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// collectArtifacts keeps the files of the profile's artifact globs in the job's artifacts
// directory and records them. What went wrong is also written to artifacts.log in the job's
// results directory.
func (r *Runner) collectArtifacts(work context.Context, job *domain.Job) error {
	prof := r.buildProfile(job)
	if prof == nil {
		return fmt.Errorf("the build profile is gone")
	}
	if r.builds.results != nil && rootdomain.RuntimeKind(prof.Runtime).IsCloud() {
		return r.collectObjects(work, job, prof)
	}
	ws := r.builds.ws.Path(job.Run.Build.Workspace)
	dest := filepath.Join(r.jobDir(job.ID), domain.ArtifactsDir)
	if rootdomain.RuntimeKind(prof.Runtime).IsCloud() {
		// A cloud job's outputs are downloaded (byte-capped) and unpacked on disk; the
		// same globs, caps and checks then apply to that directory.
		cc, ok := r.steps.(cloudStepRunner)
		if !ok {
			return fmt.Errorf("runtime %q: the pool is not brokered by this node", prof.Runtime)
		}
		stage := r.cloudStageDir(job)
		defer func() { _ = os.RemoveAll(stage) }()
		out := filepath.Join(stage, "out")
		_ = os.RemoveAll(out) // what an interrupted earlier collection unpacked
		if err := cc.CollectCloudOutputs(work, prof.Runtime, r.cloudTask(cc, prof.Runtime, job), out); err != nil {
			_ = os.WriteFile(filepath.Join(r.jobDir(job.ID), "artifacts.log"), []byte(err.Error()+"\n"), 0o600)
			if reason := domain.ReasonOf(err); reason != "" {
				return reasonError{reason: reason, msg: "see artifacts.log in the job's results"}
			}
			return fmt.Errorf("see artifacts.log in the job's results")
		}
		defer func() { _ = cc.CleanupCloud(work, prof.Runtime, r.cloudTask(cc, prof.Runtime, job)) }()
		// The archive holds workspace/<rel> and artifacts/<rel>: the task's artifacts
		// directory lands in dest as a local step's does, the globs match workspace/.
		placed, err := cloudstage.PlaceOutputs(out, dest)
		if err != nil {
			_ = os.WriteFile(filepath.Join(r.jobDir(job.ID), "artifacts.log"), []byte(err.Error()+"\n"), 0o600)
			return fmt.Errorf("see artifacts.log in the job's results")
		}
		ws = placed
	}
	vals := domain.BuildValues(job.Spec.Build, ws, job.Run.Build.Commit, dest)
	globs := make([]string, 0, len(prof.Artifacts))
	for _, g := range prof.Artifacts {
		globs = append(globs, domain.ExpandBuild(g, vals))
	}
	arts, err := r.builds.ws.Collect(domain.ArtifactRequest{Workspace: ws, Globs: globs, Dest: dest,
		MaxFile: int64(prof.MaxArtifactMiB) << 20, MaxTotal: int64(prof.MaxJobArtifactsMiB) << 20})
	if err != nil {
		_ = os.WriteFile(filepath.Join(r.jobDir(job.ID), "artifacts.log"), []byte(err.Error()+"\n"), 0o600)
		r.log.Warn("build artifacts not kept", "job", job.ID)
		return fmt.Errorf("see artifacts.log in the job's results")
	}
	r.keepArtifacts(work, job, arts)
	return nil
}

// collectObjects is collectArtifacts for a cloud job whose results are in object storage: its
// outputs move from the task's objects to the job's without touching this machine's disk, and
// the spans among them are read.
func (r *Runner) collectObjects(work context.Context, job *domain.Job, prof *domain.BuildProfile) error {
	cc, ok := r.steps.(cloudStepRunner)
	if !ok {
		return fmt.Errorf("runtime %q: the pool is not brokered by this node", prof.Runtime)
	}
	task := r.cloudTask(cc, prof.Runtime, job)
	vals := domain.BuildValues(job.Spec.Build, cloudWorkspace, job.Run.Build.Commit, cloudArtifacts)
	c := domain.CloudCollect{JobID: job.ID, MaxFile: int64(prof.MaxArtifactMiB) << 20, MaxTotal: int64(prof.MaxJobArtifactsMiB) << 20}
	for _, g := range prof.Artifacts {
		c.Globs = append(c.Globs, domain.ExpandBuild(g, vals))
	}
	for i := range job.Run.Steps {
		c.Steps = append(c.Steps, job.Run.Steps[i].Name)
	}
	arts, err := r.builds.results.CollectCloudResults(work, prof.Runtime, task, c)
	if err != nil {
		r.log.Warn("build artifacts not kept", "job", job.ID, "error", errText(err))
		if nerr := r.builds.results.NoteCloudJob(work, prof.Runtime, job.ID, "artifacts", err.Error()+"\n"); nerr != nil {
			r.log.Warn("artifacts.log not written", "job", job.ID, "error", errText(nerr))
		}
		if reason := domain.ReasonOf(err); reason != "" {
			return reasonError{reason: reason, msg: "see artifacts.log in the job's results"}
		}
		return fmt.Errorf("see artifacts.log in the job's results")
	}
	for i := range job.Run.Steps {
		r.collectSpans(work, job, &job.Run.Steps[i], map[string]bool{})
	}
	r.keepArtifacts(work, job, arts)
	r.cloudCleanup(work, prof.Runtime, task, job.ID)
	return nil
}

// keepArtifacts records a job's collected artifacts.
func (r *Runner) keepArtifacts(work context.Context, job *domain.Job, arts []domain.Artifact) {
	sort.Slice(arts, func(i, j int) bool { return arts[i].Name < arts[j].Name })
	var total int64
	for _, a := range arts {
		total += a.Bytes
	}
	job.Run.Build.Artifacts, job.Run.Build.ArtifactBytes, job.Run.Build.Collected = arts, total, true
	_ = r.store.UpdateJob(work, job) // also marks job.artifacts_ready due
	ev := *job
	ev.State = domain.JobCollecting
	r.events.artifactsReady(work, &ev)
}

// admits says whether a job of a lane beside the main one may start now. The background lane
// admits every job; the build lane admits by memory claim and quiet jobs (see claims.go).
func (r *Runner) admits(work context.Context, b *backgroundLane, job *domain.Job) bool {
	if r.holdBlocks(work, job) {
		return false // a cluster job holds this machine, or drains it
	}
	switch b.lane {
	case domain.LaneBuild:
		return r.buildAdmits(work, job)
	case domain.LaneBackground:
		if r.quietHeld(work, job) {
			return false
		}
		// its devices (shared) and, quiet, the machine are reserved in the node's ledger
		if err := r.reserveJobHardware(work, job, 0); err != nil {
			r.holds.set(job.ID, "waiting for the node's hardware: "+err.Error(), r.now())
			return false
		}
		return true
	}
	return true
}

// cloudTaskSubmitted says whether a cloud job's task may already exist: a step stored its
// unit, so the source was staged and the task does not need the checkout again.
func cloudTaskSubmitted(job *domain.Job) bool {
	for i := range job.Run.Steps {
		if domain.IsCloudStepUnit(job.Run.Steps[i].Unit) {
			return true
		}
	}
	return false
}

// reasonError is an error that carries a machine-readable reason (domain.ReasonOf).
type reasonError struct{ reason, msg string }

func (e reasonError) Error() string      { return e.msg }
func (e reasonError) StepReason() string { return e.reason }

// uploadOutputs uploads the job's declared outputs to its output sink and keeps the sink's
// receipt on the run record before the job may end done; the artifacts stay on disk until
// then. A job taken up again after a stop between the upload and its end uploads again: the
// sink returns the same job's receipt. It returns "" on success, else the error detail.
// stopped: ctx ended (the daemon stops) before the upload was accepted.
func (r *Runner) uploadOutputs(ctx, work context.Context, job *domain.Job) (detail string, stopped bool) {
	sink := job.Spec.OutputSink
	if r.builds.sink == nil {
		return "no output sink is configured on this machine for " + sink.Type, false
	}
	files, problems := domain.SelectOutputs(sink.OutputNames, job.Run.Build.Artifacts)
	if len(problems) > 0 {
		return "the declared outputs cannot be uploaded: " + strings.Join(problems, "; "), false
	}
	root := filepath.Join(r.jobDir(job.ID), domain.ArtifactsDir)
	u := domain.OutputUpload{Sink: *sink, JobID: job.ID, SourceSHA: job.Run.Build.Commit, Owner: job.Owner, Root: root, Files: files}
	if ar, ok := r.artifacts.(domain.ArtifactReader); ok && r.builds.results != nil {
		u.Open = func(ctx context.Context, name string) (io.ReadCloser, error) {
			rc, _, err := ar.OpenFile(ctx, job.ID, path.Join(domain.ArtifactsDir, name))
			return rc, err
		}
	}
	uctx, cancel := context.WithTimeout(ctx, outputUploadTimeout)
	defer cancel()
	receipt, err := r.builds.sink.UploadOutputs(uctx, u)
	if err != nil {
		if ctx.Err() != nil {
			r.log.Info("the daemon stops during the output upload; it is repeated when the job is taken up again", "job", job.ID)
			return "", true
		}
		r.log.Warn("job outputs not uploaded", "job", job.ID, "sink", sink.Type, "error", err)
		return "the outputs were not accepted by the " + sink.Type + " sink: " + err.Error(), false
	}
	job.Run.SinkReceipt = &receipt
	if err := r.store.UpdateJob(work, job); err != nil {
		r.log.Warn("output receipt not recorded; the upload is repeated if the job is taken up again", "job", job.ID, "error", err)
	}
	r.log.Info("job outputs uploaded", "job", job.ID, "sink", sink.Type, "files", len(files))
	return "", false
}

const (
	// outputUploadTimeout bounds one job's whole output upload, retries included.
	outputUploadTimeout = time.Hour
)

// stepsSucceeded reports whether every step of the job ended ok or skipped.
func stepsSucceeded(job *domain.Job) bool {
	for _, s := range job.Run.Steps {
		if s.Outcome != domain.OutcomeOK && s.Outcome != domain.OutcomeSkipped {
			return false
		}
	}
	return true
}

// collectAgain collects the artifacts, unless an earlier run of the job already collected
// them and they are all still on disk (a job taken up again during its output upload: a
// cloud job's staged outputs are gone by then).
func (r *Runner) collectAgain(work context.Context, job *domain.Job) error {
	if job.Run.Build.Collected && len(job.Run.Build.Artifacts) > 0 && !job.Run.Build.ArtifactsRemoved {
		if r.builds.results != nil {
			return nil // recorded only once they were all stored
		}
		dest := filepath.Join(r.jobDir(job.ID), domain.ArtifactsDir)
		kept := true
		for _, a := range job.Run.Build.Artifacts {
			if st, err := os.Stat(filepath.Join(dest, filepath.FromSlash(a.Name))); err != nil || st.Size() != a.Bytes {
				kept = false
				break
			}
		}
		if kept {
			return nil
		}
	}
	return r.collectArtifacts(work, job)
}
