// SPDX-License-Identifier: Apache-2.0

// Package storetest is the conformance suite of the scheduler's stores: every adapter runs
// the same tests (RunAll) against its database.
package storetest

import (
	"context"
	"database/sql"
	"testing"

	"maragu.dev/goqite"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlstore"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/webhooks"
)

// Store is every storage port an adapter implements.
type Store interface {
	domain.Store
	domain.BlobStore
	domain.PolicyStore
	domain.APIKeyStore
	domain.JobEventLedger
	domain.IsolatedLedger
	domain.IsolatedExecutor
	domain.IsolatedLoopStore
	domain.ChannelGrantStore
	webhooks.Store
	RecordIsolatedEvidence(ctx context.Context, id, evidence, sinkReceipt, verifiedHypervisor string) error
	LegacyIDIsAmbiguous(ctx context.Context, id string) (bool, error)
	RevokeActiveChannelGrants(ctx context.Context, reason string) (int, error)
	LatestAttempt(ctx context.Context, rootID string) (*domain.Job, error)
	CreateIsolatedHeadJob(ctx context.Context, id string, raw []byte, iso domain.IsolationReq, in domain.IsolatedHeadIntent, submittedBy ...string) error
	IsolatedHeadIntent(ctx context.Context, id string) (domain.IsolatedHeadIntent, error)
	CASIsolatedHeadIntent(ctx context.Context, id string, basedOn, next domain.IsolatedHeadIntent, entries ...domain.IsolatedHistoryEntry) error
	IsolatedHeadJob(ctx context.Context, id string) ([]byte, domain.IsolationReq, error)
	RecordIsolatedHistory(ctx context.Context, e domain.IsolatedHistoryEntry) error
	IsolatedHistory(ctx context.Context, headJob string, gen uint64) ([]domain.IsolatedHistoryEntry, error)
	IsolatedJobSnapshot(ctx context.Context, id string) (*domain.IsolatedJobSnapshot, error)
	DB() *sql.DB
	QueueFlavor() goqite.SQLFlavor
	Statements() sqlstore.Querier
}

// Backend makes an empty database for one test and returns what opens it; a second call
// opens the same database again, after the first store was closed.
type Backend func(t *testing.T) func() (Store, error)

// newDB is the backend of the running suite. A test binary runs one suite at a time, and its
// tests one after another.
var newDB Backend

// open returns a store over a fresh database, closed when the test ends.
func open(t *testing.T) Store {
	t.Helper()
	return reopen(t, newDB(t))
}

func reopen(t *testing.T, db func() (Store, error)) Store {
	t.Helper()
	s, err := db()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var tests = []struct {
	name string
	run  func(*testing.T)
}{
	{"ConfigStoreCRUDAndPersistence", testConfigStoreCRUDAndPersistence},
	{"EngineStateStore", testEngineStateStore},
	{"Blobs", testBlobs},
	{"BlobFiles", testBlobFiles},
	{"BlobBackends", testBlobBackends},
	{"ExecutionStore", testExecutionStore},
	{"IsolatedFenceThenLateAdmit", testIsolatedFenceThenLateAdmit},
	{"IsolatedFenceSurvivesRestart", testIsolatedFenceSurvivesRestart},
	{"IsolatedPriorAttemptOverridesFence", testIsolatedPriorAttemptOverridesFence},
	{"IsolatedChangedBindingMismatches", testIsolatedChangedBindingMismatches},
	{"IsolatedCancel", testIsolatedCancel},
	{"IsolatedCancelUnknownFences", testIsolatedCancelUnknownFences},
	{"IsolatedRefusalFencesDurably", testIsolatedRefusalFencesDurably},
	{"IsolatedLegacyAmbiguity", testIsolatedLegacyAmbiguity},
	{"IsolatedLegacyAmbiguityAllByID", testIsolatedLegacyAmbiguityAllByID},
	{"ChannelGrantBoundToAdmittedJob", testChannelGrantBoundToAdmittedJob},
	{"ReleaseRefusesChannelMismatch", testReleaseRefusesChannelMismatch},
	{"CheckChannelGrantRefusesAfterReleaseDrift", testCheckChannelGrantRefusesAfterReleaseDrift},
	{"ChannelGrantLifecycle", testChannelGrantLifecycle},
	{"ChannelGrantRevokedByCancelAndRevoke", testChannelGrantRevokedByCancelAndRevoke},
	{"ChannelGrantAttemptFinalQuarantineAndRestart", testChannelGrantAttemptFinalQuarantineAndRestart},
	{"IsolatedEvidenceRejected", testIsolatedEvidenceRejected},
	{"IsolatedTerminalNotOverwritten", testIsolatedTerminalNotOverwritten},
	{"IsolatedExecHappyPath", testIsolatedExecHappyPath},
	{"IsolatedExecGenerationRules", testIsolatedExecGenerationRules},
	{"IsolatedExecReleaseFence", testIsolatedExecReleaseFence},
	{"IsolatedExecCancelBeforeFence", testIsolatedExecCancelBeforeFence},
	{"IsolatedExecCommittedSuccessBeatsCancel", testIsolatedExecCommittedSuccessBeatsCancel},
	{"IsolatedExecEvidenceAppendOnly", testIsolatedExecEvidenceAppendOnly},
	{"IsolatedExecFailedCleanupQuarantine", testIsolatedExecFailedCleanupQuarantine},
	{"IsolatedExecRestartReconcile", testIsolatedExecRestartReconcile},
	{"IsolatedExecGenerationGlobalAndDigest", testIsolatedExecGenerationGlobalAndDigest},
	{"IsolatedFinalNeedsReleasedCurrentGeneration", testIsolatedFinalNeedsReleasedCurrentGeneration},
	{"IsolatedLegacyEvidenceRefusedOnFencedRow", testIsolatedLegacyEvidenceRefusedOnFencedRow},
	{"IsolatedReceiptImmutableAndFinalLocksDone", testIsolatedReceiptImmutableAndFinalLocksDone},
	{"IsolatedQuarantineEnforcedInTransactions", testIsolatedQuarantineEnforcedInTransactions},
	{"BeginRefusesLegacyEvidence", testBeginRefusesLegacyEvidence},
	{"BeginAndCommitRefusePresetReceipt", testBeginAndCommitRefusePresetReceipt},
	{"FinishDoneRefusesMismatchedReceipt", testFinishDoneRefusesMismatchedReceipt},
	{"IsolatedGate2CancelBeforeCheck", testIsolatedGate2CancelBeforeCheck},
	{"IsolatedGate2SingleClaim", testIsolatedGate2SingleClaim},
	{"IsolatedGate2ClaimSurvivesRestart", testIsolatedGate2ClaimSurvivesRestart},
	{"IsolatedGate2NeedsAdmittedAttempt", testIsolatedGate2NeedsAdmittedAttempt},
	{"IsolatedDoneNeedsReceipt", testIsolatedDoneNeedsReceipt},
	{"IsolatedHeadRawValidated", testIsolatedHeadRawValidated},
	{"IsolatedHeadIntentCAS", testIsolatedHeadIntentCAS},
	{"IsolatedLoopSeparatesHeadAndMemberJobs", testIsolatedLoopSeparatesHeadAndMemberJobs},
	{"IsolatedHeadFinishedEventPerGeneration", testIsolatedHeadFinishedEventPerGeneration},
	{"IsolatedMismatchNeverLeaksAnotherHead", testIsolatedMismatchNeverLeaksAnotherHead},
	{"IsolatedEvidenceRoundTrip", testIsolatedEvidenceRoundTrip},
	{"IsolatedFinishClaimedToPendingRefused", testIsolatedFinishClaimedToPendingRefused},
	{"IsolatedFinishClaimedFailedPreRefused", testIsolatedFinishClaimedFailedPreRefused},
	{"IsolatedPendingEvidenceAndDoneRefused", testIsolatedPendingEvidenceAndDoneRefused},
	{"IsolatedFinishNonTerminalTargetsRefused", testIsolatedFinishNonTerminalTargetsRefused},
	{"IsolatedClaimedCompletion", testIsolatedClaimedCompletion},
	{"PolicyRevisionsStore", testPolicyRevisionsStore},
	{"NextPendingOrder", testNextPendingOrder},
	{"SetPriorityOnlyWhilePending", testSetPriorityOnlyWhilePending},
	{"JobRoundTripListAndCounts", testJobRoundTripListAndCounts},
	{"SpansAndSettings", testSpansAndSettings},
	{"DatabaseSurvivesReopen", testDatabaseSurvivesReopen},
	{"LanesAreStoredAndSeparate", testLanesAreStoredAndSeparate},
	{"StoredInvalidAndCorruptSpecsStayReadable", testStoredInvalidAndCorruptSpecsStayReadable},
	{"UsageTransitionTilesAndDropsEmptyIntervals", testUsageTransitionTilesAndDropsEmptyIntervals},
	{"UsageInsertRefusesOverlapAndCloseNeedsAnOpenInterval", testUsageInsertRefusesOverlapAndCloseNeedsAnOpenInterval},
	{"UsageBackfillReplacesOnlyItsOwnRowsAndRollsBack", testUsageBackfillReplacesOnlyItsOwnRowsAndRollsBack},
	{"UsageMeta", testUsageMeta},
	{"JobLabelsStoredAndFiltered", testJobLabelsStoredAndFiltered},
	{"WebhookStore", testWebhookStore},
	{"JobEventLedger", testJobEventLedger},
	{"DeliveryQueues", testDeliveryQueues},
	{"PlacedByAndOddText", testPlacedByAndOddText},
	{"ConcurrentWriters", testConcurrentWriters},
}

// RunAll runs the whole suite against b.
func RunAll(t *testing.T, b Backend) {
	newDB = b
	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}
