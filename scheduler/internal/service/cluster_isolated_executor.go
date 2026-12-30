package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// IsolatedOfflineStep is one step of an offline isolated job (ISOLATION_PROFILE_KATA_OFFLINE).
// The surface fields are checked by ValidateOfflineIsolatedStep: v1 has no shared host surface.
type IsolatedOfflineStep struct {
	Name  string
	Image string
	Argv  []string
	Final bool // the last step: its outputs are the job's result
	// Attempt and Profile bind the step's evidence to the claimed attempt and requested
	// isolation profile; a mismatch is refused by the evidence check.
	Attempt int
	Profile int32

	HostShares     []string
	Volumes        []string
	Caches         []string
	DeviceClasses  []string
	RemoteDevices  []string
	ReuseWorkspace bool
	Network        string // must be "" or "none"
	// InferenceEndpoint is the allowlist key of a KATA_INFERENCE step's single host channel;
	// it must be empty for every other profile. Never a URL, host or port.
	InferenceEndpoint string
}

// ErrIsolatedSurfaceRefused: an offline isolated step asked for a host surface v1 refuses.
var ErrIsolatedSurfaceRefused = errors.New("isolated offline step: host surface refused")

// ValidateOfflineIsolatedStep refuses every shared host surface: host shares, host volumes,
// shared caches, device classes (gpu, npu, rdma, CDI), remote devices, persistent workspace
// reuse and any network other than none.
func ValidateOfflineIsolatedStep(st IsolatedOfflineStep) error {
	var bad []string
	if len(st.HostShares) > 0 {
		bad = append(bad, "host_shares")
	}
	if len(st.Volumes) > 0 {
		bad = append(bad, "volumes")
	}
	if len(st.Caches) > 0 {
		bad = append(bad, "caches")
	}
	if len(st.DeviceClasses) > 0 {
		bad = append(bad, "device_classes")
	}
	if len(st.RemoteDevices) > 0 {
		bad = append(bad, "remote_devices")
	}
	if st.ReuseWorkspace {
		bad = append(bad, "workspace reuse")
	}
	if st.Network != "" && st.Network != "none" {
		bad = append(bad, "network "+st.Network)
	}
	if len(st.Argv) == 0 || st.Image == "" || !domain.ValidSandboxGeneration(st.Name) {
		bad = append(bad, "step needs a name, image and argv")
	}
	if len(bad) > 0 {
		return fmt.Errorf("%w: %v", ErrIsolatedSurfaceRefused, bad)
	}
	return nil
}

// IsolatedSandbox is one launched step sandbox: the pinned host-owned gate is its first process
// and blocks until released. Nothing in it runs user code before Release.
type IsolatedSandbox interface {
	// Verify reads the gate's framed guest report and runs the live host+guest verifier. It
	// returns the evidence entry to persist (PASSED on success; FAILED, or empty, on error) and
	// the verified hypervisor.
	Verify(ctx context.Context) (evidence, hypervisor string, err error)
	// Release writes the release token to the gate.
	Release(ctx context.Context, token string) error
	// Wait waits for the workload; a non-zero exit is an error.
	Wait(ctx context.Context) error
	// Kill revokes listeners and streams, then kills the task (cancel or abort).
	Kill(ctx context.Context) error
	// Output returns the digest (lowercase hex SHA-256) of the step's outputs.
	Output(ctx context.Context) (digest string, err error)
}

// IsolatedLauncher creates the step's child namespace and Kata sandbox (QEMU/KVM only) running
// the pinned gate with the expected release token.
type IsolatedLauncher interface {
	Launch(ctx context.Context, memberJobID, sandboxGeneration string, st IsolatedOfflineStep, token string) (IsolatedSandbox, error)
}

// IsolatedOutputSink uploads the committed final output of generation sandboxGeneration
// (staged durably by the sandbox), idempotently by (sinkKey, digest), and returns the verified
// receipt (JSON).
type IsolatedOutputSink interface {
	Upload(ctx context.Context, memberJobID, sandboxGeneration, sinkKey, digest string) (receipt string, err error)
}

// IsolatedRun is everything RunIsolatedOffline needs besides the store.
type IsolatedRun struct {
	Launcher IsolatedLauncher
	Ops      IsolatedSandboxOps
	Sink     IsolatedOutputSink
	// PolicyAllows is the live policy check made inside the release fence.
	PolicyAllows func() bool
	// NewGeneration returns a fresh sandbox generation (defaults to a random one).
	NewGeneration func() string
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b)
}

// isolatedActiveRun is one running offline execution that CancelIsolated can interrupt.
type isolatedActiveRun struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	sb     IsolatedSandbox // the step sandbox currently launched, if any
	killed bool
}

func (a *isolatedActiveRun) setSandbox(sb IsolatedSandbox) {
	a.mu.Lock()
	a.sb = sb
	a.mu.Unlock()
}

// killActive kills the current step's sandbox (revoking its streams) without waiting for the
// executor's own context checks.
func (a *isolatedActiveRun) killActive(ctx context.Context) {
	a.mu.Lock()
	sb := a.sb
	a.killed = true
	a.mu.Unlock()
	if sb != nil {
		_ = sb.Kill(ctx)
	}
}

func (s *Service) registerIsolatedRun(id string, cancel context.CancelFunc) (*isolatedActiveRun, error) {
	s.isoRunsMu.Lock()
	defer s.isoRunsMu.Unlock()
	if s.isoRuns == nil {
		s.isoRuns = map[string]*isolatedActiveRun{}
	}
	if _, busy := s.isoRuns[id]; busy {
		return nil, fmt.Errorf("isolated job %s: already executing: %w", id, domain.ErrIsolatedInvalidTransition)
	}
	a := &isolatedActiveRun{cancel: cancel}
	s.isoRuns[id] = a
	return a, nil
}

func (s *Service) unregisterIsolatedRun(id string, a *isolatedActiveRun) {
	s.isoRunsMu.Lock()
	if s.isoRuns[id] == a {
		delete(s.isoRuns, id)
	}
	s.isoRunsMu.Unlock()
}

// interruptIsolatedRun cancels the active execution of id (if any) and kills its sandbox.
func (s *Service) interruptIsolatedRun(id string) {
	s.isoRunsMu.Lock()
	a := s.isoRuns[id]
	s.isoRunsMu.Unlock()
	if a == nil {
		return
	}
	a.cancel()
	a.killActive(context.Background())
}

// ErrIsolatedStepPlan: the offline step plan is malformed (no steps, or the final step is not
// exactly the last one).
var ErrIsolatedStepPlan = errors.New("isolated offline: invalid step plan")

// ValidateOfflineIsolatedPlan checks the plan before anything is launched: at least one step,
// exactly the last step final, and every step free of host surfaces.
func ValidateOfflineIsolatedPlan(steps []IsolatedOfflineStep) error {
	if len(steps) == 0 {
		return fmt.Errorf("%w: no steps", ErrIsolatedStepPlan)
	}
	for i, st := range steps {
		if st.Final != (i == len(steps)-1) {
			return fmt.Errorf("%w: only the last step is final (step %d final=%t)", ErrIsolatedStepPlan, i, st.Final)
		}
	}
	for _, st := range steps {
		if err := ValidateOfflineIsolatedStep(st); err != nil {
			return err
		}
	}
	return nil
}

// isolatedAdmissionReader reads the isolation a job was admitted with.
type isolatedAdmissionReader interface {
	IsolatedAdmittedIsolation(ctx context.Context, id string) (domain.IsolationReq, error)
}

// checkStepDrift refuses a plan with any step whose profile or inference endpoint differs from
// the admitted binding.
func checkStepDrift(iso domain.IsolationReq, steps []IsolatedOfflineStep) error {
	for i, st := range steps {
		if st.Profile != iso.Profile || st.InferenceEndpoint != iso.InferenceEndpoint {
			return fmt.Errorf("%w: step %d (profile %d, endpoint %q) differs from the admitted binding (profile %d, endpoint %q): %w",
				ErrIsolatedStepPlan, i, st.Profile, st.InferenceEndpoint, iso.Profile, iso.InferenceEndpoint,
				domain.ErrIsolatedFenceRefused)
		}
	}
	return nil
}

// RunIsolatedOffline runs a claimed (running) offline isolated job step by step:
//
//	BeginIsolatedSandbox -> launch sandbox running the gate -> verify host+guest ->
//	AppendIsolatedEvidence -> ReleaseIsolatedWorkload (CAS) -> release token -> wait ->
//	(final step) CommitIsolatedFinalSuccess -> upload -> RecordIsolatedSinkReceipt ->
//	teardown + independent verification -> FinishIsolated.
//
// A verification, quarantine or fence failure never releases the workload. Once a fence
// commits the job may have run, so no later failure is "failed before execution". A cancel
// (ctx, or Service.CancelIsolated for this job) kills the running workload; a committed final
// success still finishes done.
func (s *Service) RunIsolatedOffline(ctx context.Context, memberJobID string, steps []IsolatedOfflineStep, run IsolatedRun) error {
	l, err := s.isolatedLedger()
	if err != nil {
		return err
	}
	ex, ok := l.(domain.IsolatedExecutor)
	if !ok {
		return errors.New("isolated executor: store has no executor state")
	}
	admission, ok := l.(isolatedAdmissionReader)
	if !ok {
		return errors.New("isolated executor: store has no admitted binding")
	}
	if run.Launcher == nil || run.Ops == nil || run.Sink == nil {
		return errors.New("isolated executor: launcher, sandbox ops and output sink are required")
	}
	newGen := run.NewGeneration
	if newGen == nil {
		newGen = func() string { return "g-" + randomHex(12) }
	}
	// Registered before step 1: a cancel committed before BeginIsolatedSandbox is refused by
	// that transaction; one committed after it finds this registration and interrupts the run.
	ctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	active, err := s.registerIsolatedRun(memberJobID, cancelRun)
	if err != nil {
		return err
	}
	defer s.unregisterIsolatedRun(memberJobID, active)

	tctxOf := func() context.Context { return context.WithoutCancel(ctx) }
	finish := func(state, code, gen string, cause error) error {
		// Teardown must run even when ctx was cancelled. A generation never claimed in the
		// ledger (gen == "") owns no resources and is never torn down.
		tctx := tctxOf()
		cleanup := domain.CleanupVerified
		if gen != "" {
			ok, terr := run.Ops.Teardown(tctx, memberJobID, gen)
			if terr != nil || !ok {
				cleanup = domain.CleanupFailed
				s.QuarantineIsolated(fmt.Sprintf("isolated job %s: teardown not verified: %v", memberJobID, terr))
			}
		}
		if err := l.FinishIsolated(tctx, memberJobID, state, code, false, cleanup); err != nil {
			return errors.Join(cause, err)
		}
		return cause
	}
	failState := func(err error) (string, string) {
		if errors.Is(err, domain.ErrIsolatedCancelled) || errors.Is(err, context.Canceled) {
			return domain.JobCancelled.String(), ""
		}
		return domain.JobFailed.String(), "isolated_step_failed"
	}
	if err := ValidateOfflineIsolatedPlan(steps); err != nil {
		code := "invalid_steps"
		if errors.Is(err, ErrIsolatedSurfaceRefused) {
			code = "isolated_surface_refused"
		}
		return finish(domain.JobFailed.String(), code, "", err)
	}
	// Every step must match the admitted binding before any sandbox is begun or launched.
	admitted, err := admission.IsolatedAdmittedIsolation(tctxOf(), memberJobID)
	if err != nil {
		return finish(domain.JobFailed.String(), "isolated_step_failed", "", err)
	}
	if err := checkStepDrift(admitted, steps); err != nil {
		return finish(domain.JobFailed.String(), "isolated_step_drift", "", err)
	}
	// Under the trusted fixture harness the resolved launch plan itself must match a pinned
	// fixture verbatim at start, never relying on the head's or admission's checks alone.
	if h := s.isoHarness; h != nil {
		if _, err := domain.MatchTrustedFixtureLaunch(launchSteps(steps), h.Fixtures); err != nil {
			return finish(domain.JobFailed.String(), "isolated_fixture_mismatch", "",
				fmt.Errorf("isolated job %s: %w: %w", memberJobID, err, domain.ErrIsolatedFenceRefused))
		}
	}
	// The release gate is the caller's live policy AND this node's quarantine latch; the ledger
	// checks its own failed-cleanup quarantine inside the fence transaction as well.
	policy := func() bool {
		return !s.isoQuarantine.Load() && run.PolicyAllows != nil && run.PolicyAllows()
	}
	kill := func(sb IsolatedSandbox) { _ = sb.Kill(tctxOf()) }
	var gen string
	for _, st := range steps {
		if s.isolatedQuarantined(ctx) {
			return finish(domain.JobFailed.String(), "isolated_quarantined", gen,
				fmt.Errorf("isolated job %s: %w: node quarantined", memberJobID, domain.ErrIsolatedFenceRefused))
		}
		next := newGen()
		if err := ex.BeginIsolatedSandbox(ctx, memberJobID, next); err != nil {
			// The new generation was never claimed: tear down nothing for it.
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		gen = next
		token := randomHex(32)
		sb, err := run.Launcher.Launch(ctx, memberJobID, gen, st, token)
		if err != nil {
			st, code := failState(err)
			if st != domain.JobCancelled.String() {
				code = "isolated_launch_failed"
			}
			return finish(st, code, gen, err)
		}
		active.setSandbox(sb)
		evidence, hv, verr := sb.Verify(ctx)
		if verr != nil {
			if evidence != "" {
				_ = ex.AppendIsolatedEvidence(tctxOf(), memberJobID, evidence, hv)
			}
			kill(sb)
			st, code := failState(verr)
			if st != domain.JobCancelled.String() {
				code = "isolation_verification_failed"
			}
			return finish(st, code, gen, verr)
		}
		if err := ex.AppendIsolatedEvidence(ctx, memberJobID, evidence, hv); err != nil {
			kill(sb)
			st, code := failState(err)
			if st != domain.JobCancelled.String() {
				code = "isolation_evidence_refused"
			}
			return finish(st, code, gen, err)
		}
		if err := ex.ReleaseIsolatedWorkload(ctx, memberJobID, gen, policy); err != nil {
			kill(sb)
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		// From here the workload may have run, even if the token never arrives.
		if err := sb.Release(ctx, token); err != nil {
			kill(sb)
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		if err := sb.Wait(ctx); err != nil {
			kill(sb)
			st, code := failState(err)
			if ctx.Err() != nil {
				st, code = domain.JobCancelled.String(), ""
			}
			return finish(st, code, gen, err)
		}
		if ctx.Err() != nil {
			kill(sb)
			return finish(domain.JobCancelled.String(), "", gen, ctx.Err())
		}
		if !st.Final {
			active.setSandbox(nil)
			if ok, terr := run.Ops.Teardown(tctxOf(), memberJobID, gen); terr != nil || !ok {
				// finish re-runs teardown and owns the single quarantine decision.
				return finish(domain.JobFailed.String(), "isolated_step_teardown_failed", gen,
					errors.Join(errors.New("step teardown not verified"), terr))
			}
			continue
		}
		digest, err := sb.Output(ctx)
		if err != nil {
			return finish(domain.JobFailed.String(), "isolated_output_failed", gen, err)
		}
		sinkKey := "isolated/" + memberJobID
		if err := ex.CommitIsolatedFinalSuccess(ctx, memberJobID, gen, sinkKey, digest); err != nil {
			st, code := failState(err)
			ferr := finish(st, code, gen, err)
			// Never committed: the staged archive is abandoned. A failed removal quarantines
			// the node; startup CleanStaged retries it.
			if derr := run.Ops.DiscardStaged(tctxOf(), memberJobID, gen); derr != nil {
				s.QuarantineIsolated(fmt.Sprintf("isolated job %s: abandoned staged output not removed: %v", memberJobID, derr))
				ferr = errors.Join(ferr, derr)
			}
			return ferr
		}
		active.setSandbox(nil)
		// A committed success wins over a late cancel: everything after runs without ctx.
		uctx := tctxOf()
		receipt, uerr := run.Sink.Upload(uctx, memberJobID, gen, sinkKey, digest)
		if uerr == nil {
			uerr = ex.RecordIsolatedSinkReceipt(uctx, memberJobID, receipt)
		}
		if uerr != nil {
			// The job stays running with its intent committed and its staged output kept;
			// startup reconciliation uploads and finishes it. Runtime resources go now.
			if ok, terr := run.Ops.Teardown(uctx, memberJobID, gen); terr != nil || !ok {
				s.QuarantineIsolated(fmt.Sprintf("isolated job %s: teardown after upload failure not verified: %v", memberJobID, terr))
			}
			return fmt.Errorf("isolated job %s: upload (reconciled on restart): %w", memberJobID, uerr)
		}
		ferr := finish(domain.JobDone.String(), "", gen, nil)
		if ferr == nil {
			if err := run.Ops.DiscardStaged(uctx, memberJobID, gen); err != nil {
				// The job is done; the leftover archive quarantines the node until startup
				// CleanStaged removes it.
				s.QuarantineIsolated(fmt.Sprintf("isolated job %s: staged output not removed: %v", memberJobID, err))
				return fmt.Errorf("isolated job %s: discard staged output: %w", memberJobID, err)
			}
		}
		return ferr
	}
	return finish(domain.JobFailed.String(), "invalid_steps", gen, errors.New("no final step committed"))
}
