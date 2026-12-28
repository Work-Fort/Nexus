package domain

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
)

// The offline isolated executor (ISOLATION_PROFILE_KATA_OFFLINE) drives a claimed (running)
// isolated job through a durable sequence, each step one BEGIN IMMEDIATE transaction:
//
//  1. BeginIsolatedSandbox persists the step's sandbox generation before any OS or containerd
//     resource is allocated for it.
//  2. AppendIsolatedEvidence persists the observed, verified isolation evidence (append-only).
//  3. ReleaseIsolatedWorkload is the CAS release fence: only after it commits may the pinned gate
//     inside the sandbox be told to run user code. Once committed the attempt "may have run",
//     even if the release token never reached the gate.
//  4. CommitIsolatedFinalSuccess records the final success intent (sink key and output digest)
//     before any output upload, so a committed success beats a late cancel or restart.
//  5. FinishIsolated records the terminal state; a failed teardown is recorded as
//     cleanup_status=failed, which quarantines the node until MarkIsolatedCleanupVerified.
type IsolatedExecutor interface {
	BeginIsolatedSandbox(ctx context.Context, id, sandboxGeneration string) error
	AppendIsolatedEvidence(ctx context.Context, id, entry, verifiedHypervisor string) error
	ReleaseIsolatedWorkload(ctx context.Context, id, sandboxGeneration string, policyAllows func() bool) error
	CommitIsolatedFinalSuccess(ctx context.Context, id, sandboxGeneration, sinkKey, digest string) error
	RecordIsolatedSinkReceipt(ctx context.Context, id, receipt string) error
	MarkIsolatedCleanupVerified(ctx context.Context, id string) error
	IsolatedQuarantined(ctx context.Context) (bool, error)
	IsolatedRowsToReconcile(ctx context.Context) ([]IsolatedExecRow, error)
	// IsolatedStagedKeepSet lists the (member job, generation) pairs whose staged output archive
	// must be kept: running jobs with a committed final success.
	IsolatedStagedKeepSet(ctx context.Context) (map[IsolatedStagedKey]bool, error)
	// IsolatedNetNSKeepSet lists the sandbox generations whose durable child namespace state
	// must be kept: those of running jobs and of jobs whose cleanup failed.
	IsolatedNetNSKeepSet(ctx context.Context) (map[string]bool, error)
}

// IsolatedStagedKey names one staged output archive.
type IsolatedStagedKey struct{ MemberJobID, SandboxGeneration string }

// IsolatedExecRow is the executor state of an isolated job that startup reconciliation must
// look at: a running job (unknown outcome or committed success) or a terminal job whose
// teardown failed.
type IsolatedExecRow struct {
	ID                string
	State             string
	CleanupStatus     string
	SandboxGeneration string
	WorkloadReleased  bool
	FinalSucceeded    bool
	SinkKey           string
	OutputDigest      string
	// SinkReceipt is the verified receipt already recorded (crash after the receipt, before done).
	SinkReceipt string
	// HasEvidence: isolation evidence was persisted, so a sandbox was launched.
	HasEvidence bool
}

// Reconcile classifies what startup reconciliation does with a row.
func (r IsolatedExecRow) Reconcile() IsolatedReconcileAction {
	switch {
	case IsolatedStateTerminal(r.State) && r.CleanupStatus == CleanupFailed:
		return ReconcileRetryTeardown
	case r.State == JobRunning.String() && r.FinalSucceeded:
		return ReconcileFinishCommittedSuccess
	case r.State == JobRunning.String():
		return ReconcileFailUnknownOutcome
	}
	return ReconcileNone
}

// IsolatedReconcileAction is a startup reconciliation decision.
type IsolatedReconcileAction string

const (
	ReconcileNone IsolatedReconcileAction = ""
	// ReconcileRetryTeardown: re-run teardown and the independent verifier; only a clean
	// result lifts the quarantine (MarkIsolatedCleanupVerified).
	ReconcileRetryTeardown IsolatedReconcileAction = "retry_teardown"
	// ReconcileFinishCommittedSuccess: reconcile the upload by (sink_key, digest) and finish done.
	ReconcileFinishCommittedSuccess IsolatedReconcileAction = "finish_committed_success"
	// ReconcileFailUnknownOutcome: tear down, verify, finish failed/daemon_restarted with
	// failed_pre_execution=false; never reset to pending.
	ReconcileFailUnknownOutcome IsolatedReconcileAction = "fail_unknown_outcome"
)

// CodeDaemonRestarted is the error code of an isolated job whose outcome was lost to a restart.
const CodeDaemonRestarted = "daemon_restarted"

var sandboxGenerationRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidSandboxGeneration reports whether g is a usable sandbox generation (also a path element).
func ValidSandboxGeneration(g string) bool { return sandboxGenerationRE.MatchString(g) }

var (
	// ErrIsolatedFenceRefused: the release fence did not hold (claim, generation or policy
	// changed); the workload must not be released.
	ErrIsolatedFenceRefused = errors.New("isolated job: workload release fence refused")
	// ErrIsolatedEvidenceRewrite: an evidence write would drop or change earlier evidence.
	ErrIsolatedEvidenceRewrite = errors.New("isolated job: evidence is append-only")
)

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidSHA256Hex reports whether d is a 64-character lowercase hex SHA-256 digest.
func ValidSHA256Hex(d string) bool { return sha256HexRE.MatchString(d) }

// EvidencePassedForGeneration reports whether the stored evidence holds a valid PASSED entry for
// sandbox generation gen. The release fence requires it before releasing a workload.
func EvidencePassedForGeneration(raw, gen string) bool {
	if gen == "" {
		return false
	}
	evs, err := parseIsolationEvidence(raw)
	if err != nil {
		return false
	}
	for _, e := range evs {
		if e.SandboxGeneration == gen && e.Result == isoResultNames["ISOLATION_VERIFICATION_RESULT_PASSED"] {
			return true
		}
	}
	return false
}

// ReceiptMatchesDigest reports whether receipt is a strictly valid sink receipt whose digest is
// exactly digest (the committed output digest).
func ReceiptMatchesDigest(receipt, digest string) bool {
	if !ValidSHA256Hex(digest) || validateSinkReceipt(receipt) != nil {
		return false
	}
	var rc struct {
		Digest string `json:"digest"`
	}
	return json.Unmarshal([]byte(receipt), &rc) == nil && rc.Digest == digest
}
