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
				CleanupStatus: domain.CleanupVerified, IsolationEvidence: passedEvidence(b), VerifiedHypervisor: hypervisor, SinkReceipt: `{}`}
		}},
		"receipt r": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, IsolationEvidence: passedEvidence(b), VerifiedHypervisor: hypervisor, SinkReceipt: `{"r":1}`}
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
		"bare passed": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: `[{"job_id":"` + b.MemberJobID + `","attempt":1,"requested_profile":1,"verification_result":1}]`}
		}},
		"wrong attempt": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"attempt":1`, `"attempt":2`, 1)}
		}},
		"no step": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"step":"build",`, ``, 1)}
		}},
		"no sandbox generation": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"sandbox_generation":"sbx-1",`, ``, 1)}
		}},
		"no actual runtime": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"actual_runtime":"kata",`, ``, 1)}
		}},
		"kvm vcpu inactive": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"kvm_vcpu_active":true`, `"kvm_vcpu_active":false`, 1)}
		}},
		"non-loopback interface": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `["lo"]`, `["lo","eth0"]`, 1)}
		}},
		"non-loopback route": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"guest_routes":{"values":[]}`, `"guest_routes":{"values":["default via 10.0.0.1 dev eth0"]}`, 1)}
		}},
		"no guest routes": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"guest_routes":{"values":[]},`, ``, 1)}
		}},
		"wrong channel": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `CHANNEL_MODE_NONE`, `CHANNEL_MODE_SINGLE_ENDPOINT`, 1)}
		}},
		"offline with endpoint": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"channel_mode"`, `"enforced_inference_endpoint":"http://x","channel_mode"`, 1)}
		}},
		"duplicate evidence key": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, SinkReceipt: validReceipt,
				IsolationEvidence: strings.Replace(passedEvidence(b), `"step":"build"`, `"step":"build","step":"x"`, 1)}
		}},
		"verified hypervisor differs": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: "clh", SinkReceipt: validReceipt,
				IsolationEvidence: passedEvidence(b)}
		}},
		"done without receipt": {string(domain.ResolveAdmittedCompleted), func(b domain.IsolatedBinding) domain.StoredIsolatedAttempt {
			return domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
				CleanupStatus: domain.CleanupVerified, VerifiedHypervisor: hypervisor, IsolationEvidence: passedEvidence(b)}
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
