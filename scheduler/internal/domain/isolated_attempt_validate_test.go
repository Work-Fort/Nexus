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

// observed is the observed execution passed evidence must carry (attempt 1, offline profile).
const observed = `,"attempt":1,"step":"build","sandbox_generation":"sbx-1","configured_runtime":"kata","actual_runtime":"kata","resolved_image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
	`"actual_vmm":"qemu","kvm_vm_active":true,"kvm_vcpu_active":true,"guest_interfaces":{"values":["lo"]},` +
	`"guest_routes":{"values":["127.0.0.0/8 dev lo"]},"channel_mode":"ISOLATION_CHANNEL_MODE_NONE"`

func TestValidateStoredIsolatedAttempt(t *testing.T) {
	b := domain.IsolatedBinding{Head: "h", HeadJob: "j", HeadGeneration: 1, Member: "m", Attempt: 1,
		MemberJobID: "iso-x.p1", JobDigest: "sha256:00", Isolation: domain.IsolationReq{Profile: 1}}
	bv := b
	bv.Isolation.RequiredVMM = "qemu"
	passed := evidenceOf(b, observed+`,"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"`)
	done := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "done",
		CleanupStatus: domain.CleanupVerified, IsolationEvidence: passed, SinkReceipt: goodReceipt, VerifiedHypervisor: "qemu"}
	bi := b
	bi.Isolation = domain.IsolationReq{Profile: 2, InferenceEndpoint: "http://model:8080"}
	inferEv := strings.Replace(strings.Replace(passed, "KATA_OFFLINE", "KATA_INFERENCE", 1), "CHANNEL_MODE_NONE",
		"CHANNEL_MODE_SINGLE_ENDPOINT\",\"enforced_inference_endpoint\":\"http://model:8080", 1)
	rep := func(old, new string) func(*domain.StoredIsolatedAttempt) {
		return func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = strings.Replace(passed, old, new, 1) }
	}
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
			a.IsolationEvidence = `[{"jobId":"iso-x.p1","attempt":"1","step":"s","sandboxGeneration":"g","requestedProfile":1,` +
				`"actualRuntime":"kata","resolvedImageDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","actualVmm":"qemu","kvmVmActive":true,"kvmVcpuActive":true,"guestInterfaces":{},` +
				`"guestRoutes":{"values":["local 127.0.0.1 dev lo table local"]},"channelMode":1,"verificationResult":1}]`
		}), true},
		"bare passed": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = evidenceOf(b, `,"attempt":1,"verification_result":1`)
		}), false},
		"wrong attempt":          {with(done, rep(`"attempt":1`, `"attempt":2`)), false},
		"no image digest":        {with(done, rep(`"resolved_image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",`, ``)), false},
		"image tag not digest":   {with(done, rep(`"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`, `"registry.example/app:latest"`)), false},
		"image digest uppercase": {with(done, rep(`sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, `sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`)), false},
		"image digest short":     {with(done, rep(`sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, `sha256:aa`)), false},
		"no step":                {with(done, rep(`"step":"build",`, ``)), false},
		"no sandbox generation":  {with(done, rep(`"sandbox_generation":"sbx-1",`, ``)), false},
		"no actual runtime":      {with(done, rep(`"actual_runtime":"kata",`, ``)), false},
		"runtime not config":     {with(done, rep(`"actual_runtime":"kata"`, `"actual_runtime":"runc"`)), false},
		"no actual vmm":          {with(done, rep(`"actual_vmm":"qemu",`, ``)), false},
		"configured vmm differs": {with(done, rep(`"actual_vmm":"qemu"`, `"actual_vmm":"qemu","configured_vmm":"clh"`)), false},
		"kvm vm inactive":        {with(done, rep(`"kvm_vm_active":true`, `"kvm_vm_active":false`)), false},
		"kvm vcpu inactive":      {with(done, rep(`"kvm_vcpu_active":true`, `"kvm_vcpu_active":false`)), false},
		"no guest interfaces":    {with(done, rep(`"guest_interfaces":{"values":["lo"]},`, ``)), false},
		"no guest routes":        {with(done, rep(`"guest_routes":{"values":["127.0.0.0/8 dev lo"]},`, ``)), false},
		"eth0 interface":         {with(done, rep(`["lo"]`, `["lo","eth0"]`)), false},
		"default route":          {with(done, rep(`["127.0.0.0/8 dev lo"]`, `["default via 10.0.0.1 dev eth0"]`)), false},
		"offline single channel": {with(done, rep(`CHANNEL_MODE_NONE`, `CHANNEL_MODE_SINGLE_ENDPOINT`)), false},
		"offline endpoint":       {with(done, rep(`"channel_mode"`, `"enforced_inference_endpoint":"http://x","channel_mode"`)), false},
		"no verified hypervisor": {with(done, func(a *domain.StoredIsolatedAttempt) { a.VerifiedHypervisor = "" }), false},
		"hypervisor not actual":  {with(done, func(a *domain.StoredIsolatedAttempt) { a.VerifiedHypervisor = "clh" }), false},
		"duplicate evidence key": {with(done, rep(`"step":"build"`, `"step":"build","step":"x"`)), false},
		"duplicate receipt key": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.SinkReceipt = strings.Replace(goodReceipt, `"ref":"upload-1"`, `"ref":"upload-1","ref":"upload-2"`, 1)
		}), false},
		"inference ok": {with(done, func(a *domain.StoredIsolatedAttempt) { a.Binding, a.IsolationEvidence = bi, inferEv }), true},
		"inference wrong endpoint": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.Binding, a.IsolationEvidence = bi, strings.Replace(inferEv, "model:8080", "other:8080", 1)
		}), false},
		"inference no endpoint": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.Binding, a.IsolationEvidence = bi, strings.Replace(inferEv, `,"enforced_inference_endpoint":"http://model:8080"`, ``, 1)
		}), false},
		"inference no channel": {with(done, func(a *domain.StoredIsolatedAttempt) {
			a.Binding, a.IsolationEvidence = bi, strings.Replace(inferEv, "CHANNEL_MODE_SINGLE_ENDPOINT", "CHANNEL_MODE_NONE", 1)
		}), false},
		"pre-exec runtime": {with(pre, func(a *domain.StoredIsolatedAttempt) { a.IsolationEvidence = evidenceOf(b, `,"actual_runtime":"kata"`) }), false},
		"pre-exec sandbox": {with(pre, func(a *domain.StoredIsolatedAttempt) {
			a.IsolationEvidence = evidenceOf(b, `,"sandbox_generation":"g"`)
		}), false},
		"done no receipt": {with(done, func(a *domain.StoredIsolatedAttempt) { a.SinkReceipt = "" }), false},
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
			a.IsolationEvidence = evidenceOf(b, `,"requested_vmm":"qemu"`+observed+`,"verification_result":1`)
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
