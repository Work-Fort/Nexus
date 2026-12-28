package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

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

// IsolatedOutputSink uploads a committed final output, idempotently by (sinkKey, digest), and
// returns the verified receipt (JSON).
type IsolatedOutputSink interface {
	Upload(ctx context.Context, memberJobID, sinkKey, digest string) (receipt string, err error)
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

// RunIsolatedOffline runs a claimed (running) offline isolated job step by step:
//
//	BeginIsolatedSandbox -> launch sandbox running the gate -> verify host+guest ->
//	AppendIsolatedEvidence -> ReleaseIsolatedWorkload (CAS) -> release token -> wait ->
//	(final step) CommitIsolatedFinalSuccess -> upload -> RecordIsolatedSinkReceipt ->
//	teardown + independent verification -> FinishIsolated.
//
// A verification or fence failure never releases the workload. Once a fence commits the job
// may have run, so no later failure is "failed before execution". A cancelled ctx kills the
// running workload; a committed final success still finishes done.
func (s *Service) RunIsolatedOffline(ctx context.Context, memberJobID string, steps []IsolatedOfflineStep, run IsolatedRun) error {
	l, err := s.isolatedLedger()
	if err != nil {
		return err
	}
	ex, ok := l.(domain.IsolatedExecutor)
	if !ok {
		return errors.New("isolated executor: store has no executor state")
	}
	if run.Launcher == nil || run.Ops == nil || run.Sink == nil {
		return errors.New("isolated executor: launcher, sandbox ops and output sink are required")
	}
	newGen := run.NewGeneration
	if newGen == nil {
		newGen = func() string { return "g-" + randomHex(12) }
	}
	finish := func(state, code, gen string, cause error) error {
		// Teardown must run even when ctx was cancelled.
		tctx := context.WithoutCancel(ctx)
		ok, terr := run.Ops.Teardown(tctx, memberJobID, gen)
		cleanup := domain.CleanupVerified
		if terr != nil || !ok {
			cleanup = domain.CleanupFailed
			s.QuarantineIsolated(fmt.Sprintf("isolated job %s: teardown not verified: %v", memberJobID, terr))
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
	if len(steps) == 0 || !steps[len(steps)-1].Final {
		return finish(domain.JobFailed.String(), "invalid_steps", "", errors.New("isolated executor: the last step must be final"))
	}
	for _, st := range steps {
		if err := ValidateOfflineIsolatedStep(st); err != nil {
			return finish(domain.JobFailed.String(), "isolated_surface_refused", "", err)
		}
	}
	committed := false
	var gen string
	for _, st := range steps {
		gen = newGen()
		if err := ex.BeginIsolatedSandbox(ctx, memberJobID, gen); err != nil {
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		token := randomHex(32)
		sb, err := run.Launcher.Launch(ctx, memberJobID, gen, st, token)
		if err != nil {
			return finish(domain.JobFailed.String(), "isolated_launch_failed", gen, err)
		}
		evidence, hv, verr := sb.Verify(ctx)
		if verr != nil {
			if evidence != "" {
				_ = ex.AppendIsolatedEvidence(context.WithoutCancel(ctx), memberJobID, evidence, hv)
			}
			_ = sb.Kill(context.WithoutCancel(ctx))
			return finish(domain.JobFailed.String(), "isolation_verification_failed", gen, verr)
		}
		if err := ex.AppendIsolatedEvidence(ctx, memberJobID, evidence, hv); err != nil {
			_ = sb.Kill(context.WithoutCancel(ctx))
			return finish(domain.JobFailed.String(), "isolation_evidence_refused", gen, err)
		}
		if err := ex.ReleaseIsolatedWorkload(ctx, memberJobID, gen, run.PolicyAllows); err != nil {
			_ = sb.Kill(context.WithoutCancel(ctx))
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		// From here the workload may have run, even if the token never arrives.
		if err := sb.Release(ctx, token); err != nil {
			_ = sb.Kill(context.WithoutCancel(ctx))
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		if err := sb.Wait(ctx); err != nil {
			_ = sb.Kill(context.WithoutCancel(ctx))
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		if !st.Final {
			if ok, terr := run.Ops.Teardown(context.WithoutCancel(ctx), memberJobID, gen); terr != nil || !ok {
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
		if err := ex.CommitIsolatedFinalSuccess(ctx, memberJobID, sinkKey, digest); err != nil {
			st, code := failState(err)
			return finish(st, code, gen, err)
		}
		committed = true
		// A committed success wins over a late cancel: the upload runs without ctx cancellation.
		uctx := context.WithoutCancel(ctx)
		receipt, err := run.Sink.Upload(uctx, memberJobID, sinkKey, digest)
		if err != nil {
			// Stays running with the intent committed; startup reconciliation finishes it.
			return fmt.Errorf("isolated job %s: upload (reconciled on restart): %w", memberJobID, err)
		}
		if err := ex.RecordIsolatedSinkReceipt(uctx, memberJobID, receipt); err != nil {
			return fmt.Errorf("isolated job %s: receipt (reconciled on restart): %w", memberJobID, err)
		}
	}
	if !committed {
		return finish(domain.JobFailed.String(), "invalid_steps", gen, errors.New("no final step committed"))
	}
	return finish(domain.JobDone.String(), "", gen, nil)
}
