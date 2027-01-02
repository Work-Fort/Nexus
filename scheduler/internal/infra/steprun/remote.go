package steprun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Reasons a cloud step ends with (design section 10), recorded in Status.Reason.
const (
	ReasonCloudLost        = "cloud_lost"
	ReasonCloudStaging     = "cloud_staging"
	ReasonCloudCapacity    = "cloud_capacity"
	ReasonCloudCredentials = "cloud_credentials"
	ReasonCloudCredsTTL    = "cloud_credentials_ttl"
	ReasonCloudInterrupted = rootdomain.ExitReasonCloudInterrupted
	ReasonClaimExceeded    = "claim_exceeded"
)

// ReasonError is an error with a machine-readable reason of section 10; the service reads
// it through domain.ReasonOf.
type ReasonError struct {
	Reason string
	Err    error
}

func (e *ReasonError) Error() string      { return e.Reason + ": " + e.Err.Error() }
func (e *ReasonError) Unwrap() error      { return e.Err }
func (e *ReasonError) StepReason() string { return e.Reason }

func reasonErr(reason string, err error) error { return &ReasonError{Reason: reason, Err: err} }

var _ domain.ReasonedError = (*ReasonError)(nil)

// maxQueue is the pool's max_queue_minutes (default 30m).
func (r *RemoteRunner) maxQueue() time.Duration {
	if r.MaxQueue <= 0 {
		return 30 * time.Minute
	}
	return r.MaxQueue
}

// ExitCloudLost is the exit code of a cloud step whose task could not be found.
const ExitCloudLost = 255

// Staged object names under a job's key prefix (design 7.3).
const (
	stageManifest = "manifest.json"
	stageSource   = "src.tar.zst"
	stageOutputs  = "out.tar.zst"
	stageOutIndex = "out.json"
)

// CloudTaskName is the deterministic provider task name of a job: the
// idempotency key of its one submission (design 7.6). Characters outside
// [A-Za-z0-9_-] are replaced with '-'.
func CloudTaskName(clusterID, jobID string) string {
	c := clusterID
	if len(c) > 8 {
		c = c[:8]
	}
	return sanitizeTaskName("nexus-" + c + "-" + jobID)
}

func sanitizeTaskName(s string) string {
	b := []byte(s)
	for i, ch := range b {
		ok := ch == '-' || ch == '_' || (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		if !ok {
			b[i] = '-'
		}
	}
	if len(b) > 128 {
		b = b[:128]
	}
	return string(b)
}

// CloudUnit names a cloud step before it starts: cloud:<pool>/<task>#<step>.
func CloudUnit(pool, task string, step int) string { return domain.CloudStepUnit(pool, task, step) }

// IsCloudUnit reports whether a stored unit name is a cloud step's.
func IsCloudUnit(unit string) bool { return domain.IsCloudStepUnit(unit) }

// ParseCloudUnit splits a cloud unit name into its pool, task name and step index.
func ParseCloudUnit(unit string) (pool, task string, step int, err error) {
	rest, ok := strings.CutPrefix(unit, rootdomain.CloudRuntimePrefix)
	if !ok {
		return "", "", 0, fmt.Errorf("unit %q is not a cloud unit", unit)
	}
	pool, rest, ok = strings.Cut(rest, "/")
	if !ok || pool == "" {
		return "", "", 0, fmt.Errorf("unit %q has no pool", unit)
	}
	i := strings.LastIndexByte(rest, '#')
	if i <= 0 {
		return "", "", 0, fmt.Errorf("unit %q has no step index", unit)
	}
	task = rest[:i]
	step, err = strconv.Atoi(rest[i+1:])
	if err != nil || step < 0 {
		return "", "", 0, fmt.Errorf("unit %q has a bad step index", unit)
	}
	return pool, task, step, nil
}

// RemoteRunner is a domain.StepRunner that runs a job's steps as one task in a
// cloud pool, through any rootdomain.WorkloadRuntime and a StagingStore
// (design 7.6). One runner serves one pool.
type RemoteRunner struct {
	Pool string
	// Provider is the pool's provider (for example "aws-batch"), for job status.
	Provider string
	Runtime  rootdomain.WorkloadRuntime
	Store    rootdomain.StagingStore
	// Prefix is the pool's key prefix in the store; ClusterID completes a job's
	// prefix <Prefix>/<ClusterID>/<task name>/.
	Prefix      string
	ClusterID   string
	StagerImage string
	// Poll is how often status, step objects and logs are read (default 10s).
	// AdoptWait bounds how long a lookup that finds nothing is repeated after a
	// restart before the step is lost (default 3m, counted from the step's start).
	Poll      time.Duration
	AdoptWait time.Duration
	// MaxConcurrent is the pool's max_concurrent: how many of its jobs run at once (0: no cap).
	MaxConcurrent int
	// MaxQueue is the pool's max_queue_minutes; the manifest URL lives MaxQueue+5m.
	MaxQueue time.Duration
	// LogGrace bounds how long a step whose status object has arrived waits for the
	// rest of its log (its end marker) to show up in the provider's logs (default 1m).
	LogGrace time.Duration
	// URLMargin is added to the job timeout for the source and output URLs (default 15m).
	URLMargin time.Duration
	// MaxOutputBytes caps the output archive downloaded (default 4 GiB).
	MaxOutputBytes int64
	Now            func() time.Time
	// Sleep waits between polls; tests replace it to drive a fake clock.
	Sleep func(ctx context.Context, d time.Duration) error
	// SpoolDir is the directory for temp archives when a plan names no StageDir
	// (for example <results>/<job>/stage); empty means os.TempDir() for the
	// source and the output directory's parent for outputs.
	SpoolDir string
	// Stored keeps what the runner must not lose in a database and the store; nil: in files
	// beside the step's log.
	Stored *Stored
	// Logger gets the runner's warnings, for example a step log that cannot be
	// read (default slog.Default()).
	Logger *slog.Logger

	// nonces caches each task's marker nonce (design 7.4) by task name. A daemon that
	// did not stage the task reads it back from the staged manifest.
	nonces sync.Map

	baseOnce   sync.Once
	base       context.Context
	baseCancel context.CancelFunc
	// stopGrace bounds the waits in Stop (default 10s).
	stopGrace time.Duration
}

var _ domain.StepRunner = (*RemoteRunner)(nil)

func (r *RemoteRunner) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *RemoteRunner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *RemoteRunner) poll() time.Duration {
	if r.Poll > 0 {
		return r.Poll
	}
	return 10 * time.Second
}

func (r *RemoteRunner) adoptWait() time.Duration {
	if r.AdoptWait > 0 {
		return r.AdoptWait
	}
	return 3 * time.Minute
}

func (r *RemoteRunner) sleep(ctx context.Context, d time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// baseCtx is the context every watch goroutine runs under.
func (r *RemoteRunner) baseCtx() context.Context {
	r.baseOnce.Do(func() { r.base, r.baseCancel = context.WithCancel(context.Background()) })
	return r.base
}

// Close cancels every watch, without stopping any task or writing a status file,
// so a later Attach resumes each step.
func (r *RemoteRunner) Close() {
	r.baseCtx()
	r.baseCancel()
}

func (r *RemoteRunner) grace() time.Duration {
	if r.stopGrace > 0 {
		return r.stopGrace
	}
	return 10 * time.Second
}

// spool creates a temp file in dir (empty: os.TempDir()); discard closes and removes it.
func spool(dir string) (f *os.File, discard func(), err error) {
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, err
		}
	}
	f, err = os.CreateTemp(dir, "nexus-archive-*.tmp")
	if err != nil {
		return nil, nil, err
	}
	return f, func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}, nil
}

// sourceSpoolDir picks where the source archive is spooled: the plan's StageDir,
// else SpoolDir. A directory inside the source is skipped, so that the archive
// never packs itself.
func (r *RemoteRunner) sourceSpoolDir(plan *domain.RemotePlan) string {
	for _, dir := range []string{plan.StageDir, r.SpoolDir} {
		if dir == "" {
			continue
		}
		if plan.SourceDir != "" {
			if rel, err := filepath.Rel(plan.SourceDir, dir); err == nil && filepath.IsLocal(rel) {
				continue
			}
		}
		return dir
	}
	return ""
}

// JobPrefix is the store prefix of the job whose task is named task.
func (r *RemoteRunner) JobPrefix(task string) string {
	p := strings.Trim(r.Prefix, "/")
	if p != "" {
		p += "/"
	}
	return p + r.ClusterID + "/" + task + "/"
}

func stepKey(i int) string { return "steps/" + strconv.Itoa(i) + ".json" }

func (r *RemoteRunner) kind() rootdomain.RuntimeKind { return rootdomain.CloudRuntimeKind(r.Pool) }

// Detached implements domain.StepRunner: a cloud task always outlives the daemon.
func (r *RemoteRunner) Detached() bool { return true }

// KillOrphan implements domain.StepRunner: a no-op, the reaper ends remote orphans.
func (r *RemoteRunner) KillOrphan(context.Context, int, string) bool { return false }

// lookup finds the task named task. found is false only when the provider
// reports no such task; any other error is returned.
func (r *RemoteRunner) lookup(ctx context.Context, task string) (rootdomain.WorkloadStatus, bool, error) {
	st, err := r.Runtime.Status(ctx, task)
	if errors.Is(err, rootdomain.ErrWorkloadNotFound) {
		return rootdomain.WorkloadStatus{}, false, nil
	}
	if err != nil {
		return rootdomain.WorkloadStatus{}, false, err
	}
	return st, true, nil
}

// Start implements domain.StepRunner. Step 0 finds or submits the job's task;
// a later step only binds to its status object.
func (r *RemoteRunner) Start(ctx context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	if c.Remote == nil || c.Remote.TaskName == "" {
		return nil, errors.New("remote runner: step has no remote plan")
	}
	if rootdomain.RuntimeKind(c.Runtime) != r.kind() {
		return nil, fmt.Errorf("remote runner for pool %q cannot run runtime %q", r.Pool, c.Runtime)
	}
	if c.StepIndex < 0 || c.StepIndex >= len(c.Remote.Steps) {
		return nil, fmt.Errorf("remote runner: step %d outside the plan", c.StepIndex)
	}
	task := c.Remote.TaskName
	h := domain.StepHandle{Unit: CloudUnit(r.Pool, task, c.StepIndex), Status: c.StatusPath}
	submit := c.StepIndex == 0 || c.Remote.Resubmit
	if r.Stored != nil {
		job, step := stepOf(c.StatusPath, statusSuffix)
		if err := r.Stored.Steps.StartStepRun(ctx, job, step, h.Unit); err != nil {
			return nil, reasonErr(ReasonCloudStaging, err)
		}
		if !submit { // a resubmission that an earlier daemon did not finish
			d, ok, err := r.dispatchOf(ctx, task)
			if err != nil {
				return nil, reasonErr(ReasonCloudStaging, err)
			}
			submit = ok && d.State == domain.DispatchIntended
		}
	} else {
		if c.StatusPath != "" {
			_ = os.Remove(c.StatusPath)
		}
		if c.LogPath != "" {
			_ = os.Remove(logStatePath(c.LogPath))
		}
	}
	// Staging and submission also end when the runner is closed.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.baseCtx(), cancel)()
	if submit {
		if err := r.findOrSubmit(ctx, c); err != nil {
			return nil, err
		}
	} else if _, found, err := r.lookup(ctx, task); err != nil {
		return nil, providerErr(fmt.Errorf("look up task %q: %w", task, err))
	} else if !found {
		return nil, reasonErr(ReasonCloudLost, fmt.Errorf("remote runner: task %q not found for step %d", task, c.StepIndex))
	}
	return r.watch(h, task, c.StepIndex, c.LogPath, r.now(), false), nil
}

// findOrSubmit adopts the task named in the plan if it exists, else stages
// the job and submits it. Only Start reaches here; Attach never submits.
func (r *RemoteRunner) findOrSubmit(ctx context.Context, c domain.StepCommand) error {
	plan := c.Remote
	if r.Stored != nil {
		return r.dispatch(ctx, c)
	}
	if _, found, err := r.lookup(ctx, plan.TaskName); err != nil {
		return providerErr(fmt.Errorf("look up task %q: %w", plan.TaskName, err))
	} else if found {
		return nil
	}
	spec, err := r.stage(ctx, c)
	if err != nil {
		return err
	}
	if _, err := r.Runtime.Run(ctx, spec); err != nil {
		return providerErr(fmt.Errorf("submit task %q: %w", plan.TaskName, err))
	}
	return nil
}

// providerErr gives a refusal of the cloud port its reason of section 10. A submission
// that fails for no more specific cause counts as cloud_staging.
func providerErr(err error) error {
	switch {
	case errors.Is(err, rootdomain.ErrForbidden), errors.Is(err, credentials.ErrRefused):
		return reasonErr(ReasonCloudCredentials, err)
	case errors.Is(err, rootdomain.ErrInsufficientCapacity):
		return reasonErr(ReasonCloudCapacity, err)
	}
	return reasonErr(ReasonCloudStaging, err)
}

// toUpload converts a store's signed upload to the form the manifest carries.
// SizeEnforced stays on the node: the stager does not need it.
func toUpload(u rootdomain.SignedUpload) cloudstage.Upload {
	return cloudstage.Upload{Method: u.Method, URL: u.URL, Fields: u.Fields}
}

// stepTimeoutS is a step's timeout in whole seconds (rounded up), the job's when the
// step names none.
func stepTimeoutS(step, job time.Duration) int64 {
	if step <= 0 {
		step = job
	}
	return int64((step + time.Second - 1) / time.Second)
}

// newNonce returns a random hex nonce for a task's step markers (32 characters).
func newNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (r *RemoteRunner) maxOutput() int64 {
	if r.MaxOutputBytes > 0 {
		return r.MaxOutputBytes
	}
	return 4 << 30
}

// stage uploads the source and manifest and returns the task's spec.
func (r *RemoteRunner) stage(ctx context.Context, c domain.StepCommand) (rootdomain.WorkloadSpec, error) {
	plan := c.Remote
	if plan.Timeout <= 0 {
		return rootdomain.WorkloadSpec{}, errors.New("remote runner: a cloud job needs a timeout")
	}
	margin := r.URLMargin
	if margin <= 0 {
		margin = 15 * time.Minute
	}
	maxQueue := r.MaxQueue
	if maxQueue <= 0 {
		maxQueue = 30 * time.Minute
	}
	urlTTL := plan.Timeout + margin
	manifestTTL := maxQueue + 5*time.Minute
	prefix := r.JobPrefix(plan.TaskName)
	stagingErr := func(err error) error {
		if errors.Is(err, rootdomain.ErrStagingCredentialsTTL) {
			return reasonErr(ReasonCloudCredsTTL, err)
		}
		return reasonErr(ReasonCloudStaging, err)
	}

	var src *os.File // nil: the source is in the store already
	srcKey, sum := prefix+stageSource, ""
	if plan.Source != nil {
		srcKey, sum = plan.Source.Key, plan.Source.SHA256
	} else if r.Stored != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(domain.ErrNoSource)
	} else {
		f, discard, err := spool(r.sourceSpoolDir(plan))
		if err != nil {
			return rootdomain.WorkloadSpec{}, stagingErr(fmt.Errorf("spool source: %w", err))
		}
		defer discard()
		if sum, err = PackDir(plan.SourceDir, f, 4096<<20); err != nil {
			return rootdomain.WorkloadSpec{}, stagingErr(fmt.Errorf("pack source: %w", err))
		}
		src = f
	}
	srcURL, err := r.Store.SignGet(ctx, srcKey, urlTTL)
	if err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(err)
	}
	nonce, err := newNonce()
	if err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(fmt.Errorf("manifest nonce: %w", err))
	}
	m := cloudstage.Manifest{
		Version:       cloudstage.ManifestVersion,
		Job:           c.JobID,
		TaskName:      plan.TaskName,
		Nonce:         nonce,
		StartDeadline: r.now().Add(maxQueue).UTC(),
		Source:        cloudstage.Source{URL: srcURL, SHA256: sum},
		Env:           plan.Env,
		Artifacts: cloudstage.Artifacts{
			Globs: plan.ArtifactGlobs, MaxFileBytes: plan.MaxFileBytes, MaxTotalBytes: plan.MaxTotalBytes,
		},
	}
	for i, s := range plan.Steps {
		up, err := r.Store.SignUpload(ctx, prefix+stepKey(i), urlTTL, 64<<10)
		if err != nil {
			return rootdomain.WorkloadSpec{}, stagingErr(err)
		}
		m.Steps = append(m.Steps, cloudstage.Step{Name: s.Name, Argv: s.Argv, TimeoutS: stepTimeoutS(s.Timeout, plan.Timeout), StatusUpload: toUpload(up)})
	}
	up, err := r.Store.SignUpload(ctx, prefix+stageOutputs, urlTTL, r.maxOutput())
	if err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(err)
	}
	m.Artifacts.Upload = toUpload(up)
	if up, err = r.Store.SignUpload(ctx, prefix+stageOutIndex, urlTTL, 4<<20); err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(err)
	}
	m.Artifacts.IndexUpload = toUpload(up)
	// EncodeManifest validates with the stager's own rules: a manifest the stager
	// would refuse is never uploaded.
	mb, err := cloudstage.EncodeManifest(&m)
	if err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(fmt.Errorf("manifest: %w", err))
	}
	// Persist the source before the manifest, so a manifest never names a missing source.
	if src != nil {
		size, err := src.Seek(0, io.SeekCurrent)
		if err == nil {
			_, err = src.Seek(0, io.SeekStart)
		}
		if err != nil {
			return rootdomain.WorkloadSpec{}, stagingErr(fmt.Errorf("spool source: %w", err))
		}
		if err := r.Store.Upload(ctx, srcKey, src, size); err != nil {
			return rootdomain.WorkloadSpec{}, stagingErr(err)
		}
	}
	if err := r.Store.Upload(ctx, prefix+stageManifest, bytes.NewReader(mb), int64(len(mb))); err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(err)
	}
	manifestURL, err := r.Store.SignGet(ctx, prefix+stageManifest, manifestTTL)
	if err != nil {
		return rootdomain.WorkloadSpec{}, stagingErr(err)
	}
	r.nonces.Store(plan.TaskName, nonce)
	// TODO(W2): CPUMilli, DiskBytes, Architecture and SecretRefs come from the W2
	// pool config; the plan does not fill them yet.
	spec := rootdomain.WorkloadSpec{
		ID:      plan.TaskName,
		Runtime: r.kind(),
		Image:   c.Image,
		// A provider may keep the image's ENTRYPOINT (AWS Batch cannot override it),
		// so this command then runs as its arguments; the pool check says so.
		Command:      []string{"/nexus/bin/nexus-stager", "run"},
		Env:          []string{"NEXUS_STAGE_MANIFEST_URL=" + manifestURL},
		Resources:    rootdomain.ResourceLimits{MemoryBytes: plan.MemoryBytes},
		Timeout:      plan.Timeout + margin,
		CPUMilli:     plan.CPUMilli,
		GPUs:         plan.GPUs,
		DiskBytes:    plan.DiskBytes,
		Architecture: plan.Architecture,
		SecretRefs:   plan.SecretRefs,
		Labels: map[string]string{
			"nexus.cluster":        r.ClusterID,
			"nexus.job":            c.JobID,
			"nexus.start_deadline": m.StartDeadline.Format(time.RFC3339),
		},
	}
	if r.StagerImage != "" {
		spec.Init = &rootdomain.WorkloadInit{
			Image: r.StagerImage,
			// Arguments only: a provider's command replaces the image's CMD
			// and keeps its ENTRYPOINT, which is the stager binary.
			Command:    []string{"init"},
			Env:        []string{"NEXUS_STAGE_MANIFEST_URL=" + manifestURL},
			SharedPath: "/nexus",
		}
		// The init container runs as root and builds the shared volume; the main
		// container runs as spec.User or the image's USER. A numeric user is
		// handed the volume; otherwise the stager opens it to any user.
		if owner, ok := cloudstage.NumericOwner(spec.User); ok {
			spec.Init.Env = append(spec.Init.Env, cloudstage.OwnerEnv+"="+owner)
		}
	}
	return spec, nil
}

// Attach implements domain.StepRunner. It never submits: a task not found is
// looked for again every Poll for up to AdoptWait before the step is lost.
func (r *RemoteRunner) Attach(ctx context.Context, h domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	_, task, step, err := ParseCloudUnit(h.Unit)
	if err != nil {
		return nil, domain.StepGone
	}
	if r.Stored != nil {
		return r.attachStored(ctx, h, task, step)
	}
	if st, ok := readStatus(h.Status); ok && h.Status != "" {
		w := &remoteProc{h: h, done: make(chan struct{}), exit: st.Exit, oom: st.OOMKill, reason: st.Reason, detail: st.Error}
		close(w.done)
		return w, domain.StepFinished
	}
	started := r.now()
	if fi, err := os.Stat(h.Status); err == nil {
		started = fi.ModTime()
	} else if h.Status != "" {
		if fi, err := os.Stat(filepath.Dir(h.Status)); err == nil {
			started = fi.ModTime()
		}
	}
	// The runner keeps a step's log beside its status file: <name>.log and <name>.status.json.
	logPath := ""
	if base, ok := strings.CutSuffix(h.Status, ".status.json"); ok {
		logPath = base + ".log"
	}
	return r.watch(h, task, step, logPath, started, true), domain.StepRunning
}

// remoteProc is a cloud step being watched.
type remoteProc struct {
	r      *RemoteRunner
	h      domain.StepHandle
	task   string
	step   int
	done   chan struct{}
	cancel context.CancelFunc
	// since is when the step started (Start) or was started by an earlier daemon
	// (Attach): a task still queued MaxQueue after it is cancelled (7.10 guard 4).
	since time.Time
	// logPath is the step's log ("" for none).
	logPath string

	mu     sync.Mutex
	exit   int
	oom    bool
	reason string
	detail string
	logCur string
	// logs, logRead and logWarned are only used by the watch goroutine
	// (pumpLogs, drainLogs).
	logs stepLogFilter
	// logRead counts the bytes of the task's log stream read for this step.
	logRead int64
	// logWarned holds the log read failures already logged for this step, so
	// each distinct one is logged once, not at every poll.
	logWarned map[string]bool

	// With RemoteRunner.Stored: the job and the step's name there, and (watch goroutine
	// only) how its log stands, whether that was read, and whether the database is full.
	job, name string
	stored    domain.StepLog
	loaded    bool
	blocked   bool
}

var (
	_ domain.StepProcess = (*remoteProc)(nil)
	_ domain.OOMReporter = (*remoteProc)(nil)
)

// watch starts polling a step. lookingSince is non-zero for an attached step:
// a task not found is then retried until lookingSince+AdoptWait. resume picks
// the step's log up where an earlier daemon left it (Attach).
func (r *RemoteRunner) watch(h domain.StepHandle, task string, step int, logPath string, lookingSince time.Time, resume bool) *remoteProc {
	ctx, cancel := context.WithCancel(r.baseCtx())
	p := &remoteProc{r: r, h: h, task: task, step: step, logPath: logPath, done: make(chan struct{}), cancel: cancel, since: lookingSince}
	if p.since.IsZero() {
		p.since = r.now()
	}
	if r.Stored != nil {
		p.job, p.name = stepOf(h.Status, statusSuffix)
	} else if logPath != "" && resume {
		p.restoreLogState(logPath)
	}
	go func() {
		defer cancel()
		p.run(ctx, logPath, lookingSince)
	}()
	return p
}

func (p *remoteProc) finish(st Status) {
	st.Finished = p.r.now().UTC()
	p.setResult(st)
	if p.r.Stored != nil {
		p.storeResult(st)
		close(p.done)
		return
	}
	if p.h.Status != "" {
		_ = writeStatusFile(p.h.Status, st)
	}
	if p.logPath != "" {
		// The step has its result: no later daemon resumes its log.
		_ = os.Remove(logStatePath(p.logPath))
	}
	close(p.done)
}

func (p *remoteProc) setResult(st Status) {
	p.mu.Lock()
	p.exit, p.oom, p.reason, p.detail = st.Exit, st.OOMKill, st.Reason, st.Error
	p.mu.Unlock()
}

// abandon ends the watch of a closed runner. The task still runs, so no status
// file is written.
func (p *remoteProc) abandon() {
	p.setResult(Status{Exit: ExitCloudLost, Reason: ReasonCloudLost})
	close(p.done)
}

func writeStatusFile(path string, st Status) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(st)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// stepObject reads the step's status object, steps/<i>.json, which the stager writes
// as a cloudstage.StepStatus, and maps it to the runner's Status. ok is false while
// the object is missing or unreadable.
func (p *remoteProc) stepObject(ctx context.Context) (Status, bool) {
	var buf bytes.Buffer
	if _, err := p.r.Store.Download(ctx, p.r.JobPrefix(p.task)+stepKey(p.step), &buf, 64<<10); err != nil {
		return Status{}, false
	}
	return decodeStepStatus(buf.Bytes())
}

// decodeStepStatus maps the stager's step status to the runner's: a timeout gets the
// time-limit reason the container runner uses, a kill for memory claim_exceeded, and a
// task told to stop cloud_interrupted. That says only why the step ended: the stager
// cannot tell a reclaim from the node's own terminate, so a job that was cancelled stays
// cancelled because its runner asked for the stop (Runner.runStep, Runner.cloudRetry).
func decodeStepStatus(b []byte) (Status, bool) {
	var ss cloudstage.StepStatus
	if err := json.Unmarshal(b, &ss); err != nil {
		return Status{}, false
	}
	st := Status{Exit: ss.ExitCode, Timeout: ss.TimedOut, OOMKill: ss.OOMHint, Error: ss.Error}
	switch {
	case ss.Interrupted:
		st.Reason, st.OOMKill, st.Timeout = ReasonCloudInterrupted, false, false
		if st.Exit == 0 {
			st.Exit = 143 // an interrupted step never counts as done
		}
	case st.Timeout:
		st.Reason = rootdomain.ExitReasonTimeLimit
	case st.OOMKill && st.Exit != 0:
		st.Reason = ReasonClaimExceeded
	default:
		st.OOMKill = false
	}
	return st, true
}

func (p *remoteProc) run(ctx context.Context, logPath string, lookingSince time.Time) {
	r := p.r
	for {
		if logPath != "" {
			p.pumpLogs(ctx, logPath)
		}
		// The step's own status object is the authority once it exists.
		if st, ok := p.stepObject(ctx); ok {
			p.drainLogs(ctx, logPath)
			p.finish(st)
			return
		}
		ws, found, err := r.lookup(ctx, p.task)
		switch {
		case err != nil:
			// Provider unreachable or throttled: keep the last state, retry.
		case !found:
			if lookingSince.IsZero() || r.now().Sub(lookingSince) >= r.adoptWait() {
				p.finish(Status{Exit: ExitCloudLost, Reason: ReasonCloudLost})
				return
			}
		case ws.State == rootdomain.WorkloadExited:
			lookingSince = time.Time{}
			// One more read: the stager may have uploaded just before it exited.
			if st, ok := p.stepObject(ctx); ok {
				p.drainLogs(ctx, logPath)
				p.finish(st)
				return
			}
			st := Status{Exit: 1, Error: "the task ended without reporting this step"}
			if ws.Exit != nil {
				st.Exit, st.OOMKill, st.Reason = ws.Exit.ExitCode, ws.Exit.OOMKilled, ws.Exit.Reason
				if ws.Exit.Error != "" {
					// for example "Task failed to start: stager init exited 70"
					st.Error = ws.Exit.Error
				}
				if st.Exit == 0 {
					// The task ended well but never reported this step: it was not run.
					st.Exit = 1
				}
				if st.OOMKill && st.Reason == "" {
					st.Reason = ReasonClaimExceeded
				}
			}
			if logPath != "" {
				p.pumpLogs(ctx, logPath)
				p.copyInitLog(ctx, logPath)
				if r.Stored != nil {
					p.flushLog(ctx)
				}
			}
			p.finish(st)
			return
		case ws.State == rootdomain.WorkloadCreated && r.now().Sub(p.since) >= r.maxQueue():
			// Still queued past max_queue_minutes: the pool has no capacity. The task is
			// terminated so it cannot start later on its own (7.10 guard 4).
			stopCtx, cancel := context.WithTimeout(ctx, time.Minute)
			_ = r.stopProvider(stopCtx, p.task, 0)
			cancel()
			p.finish(Status{Exit: 1, Reason: ReasonCloudCapacity})
			return
		default:
			lookingSince = time.Time{}
		}
		if r.sleep(ctx, r.poll()) != nil {
			if r.baseCtx().Err() != nil {
				p.abandon()
				return
			}
			p.finish(Status{Exit: ExitCloudLost, Reason: ReasonCloudLost})
			return
		}
	}
}

// pumpLogs appends the step's new log lines to its log file. The task has one log
// stream for every step; the stager frames each step's output with marker lines
// carrying the manifest's nonce, so only this step's lines are kept, without the
// markers. A task whose manifest is gone (or has no nonce) gets the whole stream.
func (p *remoteProc) pumpLogs(ctx context.Context, logPath string) {
	ls, ok := p.r.Runtime.(rootdomain.LogStreamer)
	if !ok {
		return
	}
	nonce, err := p.r.nonceFor(ctx, p.task)
	if err != nil {
		// The store is unreachable: try again at the next poll.
		p.warnLogRead("cloud step log: marker nonce lookup failed", err)
		return
	}
	if p.r.Stored != nil {
		p.pumpStored(ctx, ls, nonce)
		return
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	p.mu.Lock()
	cur := p.logCur
	p.mu.Unlock()
	var raw bytes.Buffer
	next, err := ls.StreamLogs(ctx, p.task, cur, &raw)
	if err != nil {
		p.warnLogRead("cloud step log: reading the log failed", err)
		return
	}
	p.logRead += int64(raw.Len())
	// Only the watch goroutine pumps, so p.logs needs no lock.
	p.logs.nonce, p.logs.known, p.logs.step = nonce, true, p.step
	if p.logs.nonce == "" && raw.Len() > 0 {
		p.logs.sawMarker = true // no markers: any line means the task's main container ran
	}
	_, _ = f.Write(p.logs.filter(raw.Bytes()))
	p.mu.Lock()
	moved := next != p.logCur
	p.logCur = next
	p.mu.Unlock()
	if moved || raw.Len() > 0 {
		if fi, err := f.Stat(); err == nil {
			p.saveLogState(logPath, fi.Size())
		}
	}
}

// remoteLogState is a step's log progress, kept beside its log (logStatePath) so a
// daemon that attaches to the step after a restart carries on where the last one
// stopped: same provider cursor, same place in the step's marker frame.
type remoteLogState struct {
	Cursor string `json:"cursor"`
	// Size is the step log's size when the state was saved; anything after it was
	// written past the cursor and is cut off before reading on.
	Size      int64  `json:"size"`
	Read      int64  `json:"read"`
	InStep    bool   `json:"in_step,omitempty"`
	Ended     bool   `json:"ended,omitempty"`
	Trailing  bool   `json:"trailing,omitempty"`
	SawMarker bool   `json:"saw_marker,omitempty"`
	Partial   []byte `json:"partial,omitempty"`
}

// logStatePath is where a step's log progress is kept: beside its log.
func logStatePath(logPath string) string { return logPath + ".cursor.json" }

func (p *remoteProc) saveLogState(logPath string, size int64) {
	p.mu.Lock()
	cur := p.logCur
	p.mu.Unlock()
	st := remoteLogState{
		Cursor: cur, Size: size, Read: p.logRead,
		InStep: p.logs.inStep, Ended: p.logs.ended, Trailing: p.logs.trailing, SawMarker: p.logs.sawMarker,
		Partial: p.logs.partial,
	}
	b, _ := json.Marshal(st)
	path := logStatePath(logPath)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// restoreLogState picks up a step's log where the daemon that watched it before
// stopped. Without a saved state (it never read a line, or predates the state file)
// the log is read again from the start of the stream, so the log file is emptied
// first; with one, whatever was written after the state was saved is cut off and
// read again.
func (p *remoteProc) restoreLogState(logPath string) {
	var st remoteLogState
	b, err := os.ReadFile(logStatePath(logPath))
	if err != nil || json.Unmarshal(b, &st) != nil {
		st = remoteLogState{}
	}
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > st.Size {
		if err := os.Truncate(logPath, st.Size); err != nil {
			// The extra lines cannot be cut off: keep them and read on from the end of
			// the stream already seen, rather than writing them twice.
			p.r.logger().Warn("cloud step log: cannot trim the log for a resume", "task", p.task, "step", p.step, "error", err)
		}
	}
	p.logCur, p.logRead = st.Cursor, st.Read
	p.logs.inStep, p.logs.ended, p.logs.trailing, p.logs.sawMarker = st.InStep, st.Ended, st.Trailing, st.SawMarker
	p.logs.partial = st.Partial
}

// initLogTail bounds the init container log copied into a step log.
const (
	initLogTail  = 200
	initLogBytes = 64 << 10
)

// copyInitLog appends the init container's log to the step's log when the task's main
// container never ran (no marker and no line of it was ever read): the init container
// failed, or the main one never started, and the init log is then the only account of
// why.
func (p *remoteProc) copyInitLog(ctx context.Context, logPath string) {
	if p.logs.sawMarker {
		return
	}
	il, ok := p.r.Runtime.(rootdomain.InitLogReader)
	if !ok {
		return
	}
	data, err := il.InitLogs(ctx, p.task, initLogTail, initLogBytes)
	if err != nil {
		p.warnLogRead("cloud step log: reading the init container log failed", err)
		return
	}
	if len(data) == 0 {
		return
	}
	if data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if p.r.Stored != nil {
		if p.loaded || p.loadLog(ctx) == nil {
			if err := p.appendLog(ctx, append([]byte(initLogHeader), data...), p.LogCursor()); err != nil {
				p.warnLogRead("cloud step log: storing the init container log failed", err)
			}
		}
		return
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = io.WriteString(f, initLogHeader)
	_, _ = f.Write(data)
}

// initLogHeader starts the init container log copied into a step log.
const initLogHeader = "nexus: the task's main container did not run; init container log:\n"

// drainLogs pumps the step's log until its end marker has been read: the stager
// uploads the step's status right after printing that marker, and a provider's log
// service may show the lines later, often after the task has already ended (a quick
// step's task exits seconds before its lines are searchable). So the task ending is
// no reason to stop; it stops when the log has no markers to wait for, or after
// LogGrace.
func (p *remoteProc) drainLogs(ctx context.Context, logPath string) {
	if logPath == "" {
		return
	}
	r := p.r
	if r.Stored != nil {
		defer p.flushLog(ctx)
	}
	until := r.now().Add(r.logGrace())
	for {
		p.pumpLogs(ctx, logPath)
		if p.blocked { // the lines are there, but cannot be stored yet: they are not given up
			until = r.now().Add(r.logGrace())
		}
		if p.logs.ended || (p.logs.known && p.logs.nonce == "") {
			return
		}
		if !r.now().Before(until) {
			if !p.logWarned[logGraceWarning] {
				p.markLogWarned(logGraceWarning)
				r.logger().Warn("cloud step log: gave up waiting for the step's end marker",
					"task", p.task, "step", p.step, "log_grace", r.logGrace(), "bytes_read", p.logRead)
			}
			return
		}
		if r.sleep(ctx, r.poll()) != nil {
			return
		}
	}
}

// logGraceWarning keys the LogGrace warning in remoteProc.logWarned.
const logGraceWarning = "\x00log_grace"

// warnLogRead logs a failed log read of the step, once per distinct failure.
func (p *remoteProc) warnLogRead(msg string, err error) {
	key := msg + ": " + err.Error()
	if p.logWarned[key] {
		return
	}
	p.markLogWarned(key)
	p.r.logger().Warn(msg, "task", p.task, "step", p.step, "error", err)
}

func (p *remoteProc) markLogWarned(key string) {
	if p.logWarned == nil {
		p.logWarned = map[string]bool{}
	}
	p.logWarned[key] = true
}

func (r *RemoteRunner) logGrace() time.Duration {
	if r.LogGrace > 0 {
		return r.LogGrace
	}
	return time.Minute
}

// nonceFor is a task's marker nonce: the one staged by this runner, else the one in
// the staged manifest. It is "" (keep every line) when the manifest is gone.
func (r *RemoteRunner) nonceFor(ctx context.Context, task string) (string, error) {
	if v, ok := r.nonces.Load(task); ok {
		return v.(string), nil
	}
	var buf bytes.Buffer
	_, err := r.Store.Download(ctx, r.JobPrefix(task)+stageManifest, &buf, 1<<20)
	if errors.Is(err, rootdomain.ErrStagingNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var m struct {
		Nonce string `json:"nonce"`
	}
	if json.Unmarshal(buf.Bytes(), &m) != nil {
		m.Nonce = ""
	}
	r.nonces.Store(task, m.Nonce)
	return m.Nonce, nil
}

// stepLogFilter picks one step's lines out of a task's log stream. It keeps a
// partial last line until its newline arrives.
type stepLogFilter struct {
	nonce  string
	known  bool // nonce has been looked up ("" then means: no markers)
	step   int
	inStep bool
	ended  bool // the step's end marker has been read
	// sawMarker is set once any marker of the task has been read (with no nonce, any
	// line): the task's main container ran the stager.
	sawMarker bool
	// trailing is set from the step's end marker until the next start marker:
	// the stager's own lines there (an upload of this step's status or of the
	// outputs failing) are kept, so the step's log says why it failed.
	trailing bool
	partial  []byte
}

// stagerLinePrefix starts every line the stager itself prints.
const stagerLinePrefix = "nexus-stager: "

func (f *stepLogFilter) filter(b []byte) []byte {
	if f.nonce == "" {
		return b
	}
	data := append(f.partial, b...)
	f.partial = nil
	var out []byte
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			f.partial = append([]byte(nil), data...)
			break
		}
		line := data[:i+1]
		data = data[i+1:]
		if m, ok := cloudstage.ParseMarker(string(line), f.nonce); ok {
			f.sawMarker = true
			f.inStep = m.Kind == cloudstage.MarkerStart && m.Index == f.step
			if m.Kind == cloudstage.MarkerStart {
				f.trailing = false
			}
			if m.Kind == cloudstage.MarkerEnd && m.Index == f.step {
				f.ended, f.trailing = true, true
			}
			continue
		}
		if f.inStep || (f.trailing && bytes.HasPrefix(line, []byte(stagerLinePrefix))) {
			out = append(out, line...)
		}
	}
	return out
}

// LogCursor is the provider log cursor reached, to be stored with the step.
func (p *remoteProc) LogCursor() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.logCur
}

func (p *remoteProc) PID() int                  { return 0 }
func (p *remoteProc) Handle() domain.StepHandle { return p.h }
func (p *remoteProc) Done() <-chan struct{}     { return p.done }

func (p *remoteProc) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exit
}

func (p *remoteProc) OOMKilled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.oom
}

// Detail is the free-text cause the step ended with, for the job's error detail ("" for
// none): the stager's error, or the provider's when the task ended without a report.
func (p *remoteProc) Detail() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.detail
}

// Reason is the machine-readable cause the step ended with ("" for a plain exit).
func (p *remoteProc) Reason() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reason
}

// Stop terminates the task, queued or running, and waits for the step to end.
// If the task cannot be terminated, or ctx ends first, the watch is cancelled;
// Stop never waits longer than the grace period after that.
func (p *remoteProc) Stop(ctx context.Context) {
	select {
	case <-p.done:
		if p.r != nil {
			// The step ended but the task may still be running.
			_ = p.stopTask(ctx)
		}
		return
	default:
	}
	if p.stopTask(ctx) == nil {
		// The watch sees the ended task at its next poll.
		seen := time.NewTimer(p.r.poll() + p.r.grace())
		defer seen.Stop()
		select {
		case <-p.done:
			return
		case <-ctx.Done():
		case <-seen.C:
		}
	}
	p.cancel()
	t := time.NewTimer(p.r.grace())
	defer t.Stop()
	select {
	case <-p.done:
	case <-t.C:
	}
}

func (p *remoteProc) stopTask(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.r.grace())
	defer cancel()
	return p.r.stopProvider(ctx, p.task, 0)
}

// CollectOutputs downloads a job's output archive, at most MaxOutputBytes, and
// unpacks it into dir with the hardened unpacker, for Workspaces.Collect.
//
// The stager uploads the outputs after the last step's status, then exits, so this
// first waits for the task to end (for at most URLMargin, default 15 minutes).
func (r *RemoteRunner) CollectOutputs(ctx context.Context, task, dir string) error {
	r.waitEnded(ctx, task)
	spoolDir := r.SpoolDir
	if spoolDir == "" {
		spoolDir = filepath.Dir(dir)
	}
	out, discard, err := spool(spoolDir)
	if err != nil {
		return reasonErr(ReasonCloudStaging, fmt.Errorf("spool outputs: %w", err))
	}
	defer discard()
	_, err = r.Store.Download(ctx, r.JobPrefix(task)+stageOutputs, out, r.maxOutput())
	if errors.Is(err, rootdomain.ErrStagingNotFound) {
		return nil // no outputs
	}
	if err != nil {
		return reasonErr(ReasonCloudStaging, fmt.Errorf("download outputs: %w", err))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return reasonErr(ReasonCloudStaging, fmt.Errorf("spool outputs: %w", err))
	}
	return UnpackArchive(out, dir, r.maxOutput())
}

// Cleanup removes a job's staged objects.
func (r *RemoteRunner) Cleanup(ctx context.Context, task string) error {
	if err := r.leading(ctx); err != nil {
		return err
	}
	r.nonces.Delete(task)
	if err := r.Store.DeletePrefix(ctx, r.JobPrefix(task)); err != nil {
		return err
	}
	return r.endDispatch(ctx, task, "finished")
}

// CancelQueued terminates the job's task if it is still queued (7.10 guard 4).
// It reports whether it terminated one.
func (r *RemoteRunner) CancelQueued(ctx context.Context, task string) (bool, error) {
	st, found, err := r.lookup(ctx, task)
	if err != nil || !found || st.State != rootdomain.WorkloadCreated {
		return false, err
	}
	return true, r.stopProvider(ctx, task, 0)
}

// waitEnded polls until the task has ended, cannot be found, or URLMargin has passed.
func (r *RemoteRunner) waitEnded(ctx context.Context, task string) {
	limit := r.URLMargin
	if limit <= 0 {
		limit = 15 * time.Minute
	}
	until := r.now().Add(limit)
	for r.now().Before(until) {
		st, found, err := r.lookup(ctx, task)
		if err == nil && (!found || st.State == rootdomain.WorkloadExited) {
			return
		}
		if r.sleep(ctx, r.poll()) != nil {
			return
		}
	}
}

// Terminate stops task whatever state it is in (queued or running); a task that has
// exited or cannot be found is left as it is. Every non-done end of a cloud job calls it
// so that a task the job no longer waits for does not run on (design 7.10).
func (r *RemoteRunner) Terminate(ctx context.Context, task string) error {
	st, found, err := r.lookup(ctx, task)
	if err != nil || !found || st.State == rootdomain.WorkloadExited {
		return err
	}
	return r.stopProvider(ctx, task, r.grace())
}
