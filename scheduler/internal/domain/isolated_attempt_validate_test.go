package domain_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const goodReceipt = `{"type":"blob-store","ref":"upload-1","digest":"abababababababababababababababababababababababababababababababab"}`

func evidenceOf(b domain.IsolatedBinding, extra string) string {
	return fmt.Sprintf(`[{"job_id":%q,"requested_profile":"ISOLATION_PROFILE_KATA_OFFLINE"%s}]`, b.MemberJobID, extra)
}

func TestValidateStoredIsolatedAttempt(t *testing.T) {
	b := domain.IsolatedBinding{Head: "h", HeadJob: "j", HeadGeneration: 1, Member: "m", Attempt: 1,
		MemberJobID: "iso-x.p1", JobDigest: "sha256:00", Isolation: domain.IsolationReq{Profile: 1}}
	bv := b
	bv.Isolation.RequiredVMM = "qemu"
	passed := evidenceOf(b, `,"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"`)
	done := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
		CleanupStatus: domain.CleanupVerified, IsolationEvidence: passed, SinkReceipt: goodReceipt}
	pre := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed",
		ErrorCode: domain.CodeIsolationUnavailable, FailedPreExecution: true, CleanupStatus: domain.CleanupVerified}
	fenced := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}
	with := func(a domain.StoredIsolatedAttempt, f func(*domain.StoredIsolatedAttempt)) domain.StoredIsolatedAttempt {
		f(&a)
		return a
	}
	for name, tc := range map[string]struct {
		a  domain.StoredIsolatedAttempt
		ok bool
	}{
		"done": {done, true},
		"done camel evidence": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = `[{"jobId":"iso-x.p1","requestedProfile":1,"verificationResult":1,"kvmVmActive":true,"guestRoutes":{"values":["r"]}}]`
		}), true},
		"done no receipt": {with(done, func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = "" }), true},
		"pre-exec":        {pre, true},
		"fenced":          {fenced, true},
		"fenced unknown":  {with(fenced, func(a *domain.StoredIsolatedAttempt) { a.CleanupStatus = domain.CleanupUnknown }), true},
		"running":         {domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "running"}, true},
		"receipt {}":      {with(done, func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = `{}` }), false},
		"receipt r":       {with(done, func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = `{"r":1}` }), false},
		"receipt extra key": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.SinkReceipt = strings.TrimSuffix(goodReceipt, "}") + `,"x":"y"}`
		}), false},
		"receipt upper hex": {with(done, func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = strings.ReplaceAll(goodReceipt, "ab", "AB") }), false},
		"receipt no ref": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.SinkReceipt = strings.Replace(goodReceipt, `"upload-1"`, `""`, 1)
		}), false},
		"evidence {}":      {with(done, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = `{}` }), false},
		"evidence unknown": {with(done, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = `[{"r":1}]` }), false},
		"evidence twice": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = evidenceOf(b, `,"verification_result":1,"verificationResult":1`)
		}), false},
		"evidence bad enum": {with(done, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"verification_result":9`) }), false},
		"evidence bad type": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = evidenceOf(b, `,"verification_result":1,"kvm_vm_active":"yes"`)
		}), false},
		"evidence wrong job": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = strings.Replace(passed, "iso-x.p1", "iso-y.p1", 1)
		}), false},
		"evidence wrong prof": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = strings.Replace(passed, "KATA_OFFLINE", "KATA_INFERENCE", 1)
		}), false},
		"evidence wrong vmm": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = evidenceOf(b, `,"requested_vmm":"qemu","verification_result":1`)
		}), false},
		"done no evidence": {with(done, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = "" }), false},
		"done not passed":  {with(done, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"verification_result":2`) }), false},
		"done error code":  {with(done, func(a *domain.StoredIsolatedAttempt) { a.ErrorCode = "boom" }), false},
		"done vmm ok": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.Binding = bv
			a.VerifiedHypervisor = "qemu"
			a.IsolationEvidence = evidenceOf(b, `,"requested_vmm":"qemu","actual_vmm":"qemu","verification_result":1`)
		}), true},
		"done hypervisor not vmm": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.Binding = bv
			a.VerifiedHypervisor = "clh"
			a.IsolationEvidence = evidenceOf(b, `,"requested_vmm":"qemu","verification_result":1`)
		}), false},
		"done actual not vmm": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.Binding = bv
			a.IsolationEvidence = evidenceOf(b, `,"requested_vmm":"qemu","actual_vmm":"clh","verification_result":1`)
		}), false},
		"pre-exec kvm":      {with(pre, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"kvm_vm_active":true`) }), false},
		"pre-exec vcpu":     {with(pre, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"kvm_vcpu_active":true`) }), false},
		"pre-exec vmm":      {with(pre, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"actual_vmm":"qemu"`) }), false},
		"pre-exec passed":   {with(pre, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"verification_result":1`) }), false},
		"pre-exec running":  {with(pre, func(a *domain.StoredIsolatedAttempt) { a.JobState = "running" }), false},
		"pre-exec receipt":  {with(pre, func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = goodReceipt }), false},
		"fenced error code": {with(fenced, func(a *domain.StoredIsolatedAttempt) { a.ErrorCode = "x" }), false},
		"fenced cleanup":    {with(fenced, func(a *domain.StoredIsolatedAttempt) { a.CleanupStatus = domain.CleanupVerified }), false},
		"fenced state":      {with(fenced, func(a *domain.StoredIsolatedAttempt) { a.JobState = "failed" }), false},
		"fenced evidence":   {with(fenced, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = passed }), false},
		"fenced pre-exec":   {with(fenced, func(a *domain.StoredIsolatedAttempt) { a.FailedPreExecution = true }), false},
		"unknown status":    {with(done, func(a *domain.StoredIsolatedAttempt) { a.Status = "weird" }), false},
		"unknown state":     {with(done, func(a *domain.StoredIsolatedAttempt) { a.JobState = "weird" }), false},
		"unknown cleanup":   {with(done, func(a *domain.StoredIsolatedAttempt) { a.CleanupStatus = "weird" }), false},
	} {
		err := domain.ValidateStoredIsolatedAttempt(tc.a)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, domain.ErrInvalidStoredIsolatedAttempt)) {
			t.Errorf("%s: %v", name, err)
		}
		if domain.IsolatedAttemptConsistent(tc.a) != tc.ok {
			t.Errorf("%s: IsolatedAttemptConsistent disagrees", name)
		}
		if tc.a.SinkReceipt != "" && strings.ToLower(tc.a.JobState) == "done" && domain.IsolatedAttemptCompleted(tc.a) != tc.ok {
			t.Errorf("%s: IsolatedAttemptCompleted disagrees", name)
		}
	}
}
