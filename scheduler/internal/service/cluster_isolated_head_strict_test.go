package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// The head folds no member answer whose attempt record is not strictly valid: bad receipts,
// evidence bound elsewhere, a pre-execution failure whose evidence shows a sandbox ran, or a
// fence carrying admitted-only fields. The attempt stays uncertain and nothing is replaced.
func TestIsolatedHeadRejectsInvalidAttemptRecords(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		outcome string
		attempt func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt
	}{
		"receipt {}": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, IsolationEvidence: passedEvidence(b), SinkReceipt: `{}`}
		}},
		"receipt r": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, IsolationEvidence: passedEvidence(b), SinkReceipt: `{"r":1}`}
		}},
		"wrong job id": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), b.MemberJobID, "iso-other.p1", 1)}
		}},
		"pre-exec with kvm": {string(domain.ResolveAdmittedTerminal), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed",
				ErrorCode: domain.CodeIsolationUnavailable, FailedPreExecution: true, CleanupStatus: domain.CleanupVerified,
				IsolationEvidence: `[{"job_id":"` + b.MemberJobID + `","requested_profile":1,"kvm_vm_active":true}]`}
		}},
		"pre-exec with vmm": {string(domain.ResolveAdmittedTerminal), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed",
				ErrorCode: domain.CodeIsolationUnavailable, FailedPreExecution: true, CleanupStatus: domain.CleanupVerified,
				IsolationEvidence: `[{"job_id":"` + b.MemberJobID + `","requested_profile":1,"actual_vmm":"qemu"}]`}
		}},
		"fenced with error code": {string(domain.ResolveFencedNeverAdmitted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted, ErrorCode: "x"}
		}},
		"fenced with cleanup": {string(domain.ResolveFencedNeverAdmitted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted, CleanupStatus: domain.CleanupVerified}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s, f, c, raw := headFixture(t, 3, "head")
			f.admit = func(string, domain.IsolatedBinding) (*domain.IsolatedAdmitResult, error) {
				return nil, errors.New("timeout")
			}
			_, _ = c.Dispatch(ctx, "hj", "a", raw, isoP1)
			f.resolve = func(_ string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
				a := tc.attempt(b)
				return &domain.IsolatedResolveResult{Outcome: domain.ResolveIsolatedOutcome(tc.outcome), Attempt: &a}, nil
			}
			if _, err := c.Resolve(ctx, "hj"); !errors.Is(err, service.ErrIsolatedAnswerRejected) {
				t.Fatalf("resolve: %v", err)
			}
			in, _ := s.IsolatedHeadIntent(ctx, "hj")
			if !in.Uncertain || in.Completed {
				t.Fatalf("intent %+v", in)
			}
			if _, err := c.Dispatch(ctx, "hj", "b", raw, isoP1); err == nil {
				t.Fatal("replacement dispatched over an invalid answer")
			}
		})
	}
}
