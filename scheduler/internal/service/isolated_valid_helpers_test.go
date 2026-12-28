package service_test

import (
	"fmt"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// hypervisor is the VMM passedEvidence observed (the attempt's verified hypervisor).
const hypervisor = "qemu"

// validReceipt is a strictly valid OutputSinkReceipt.
const validReceipt = `{"type":"blob-store","ref":"upload-1","digest":"abababababababababababababababababababababababababababababababab"}`

// passedEvidence is strictly valid ProtoJSON evidence, bound to b, that passed verification.
func passedEvidence(b domain.IsolatedBinding) string {
	return fmt.Sprintf(`[{"job_id":%q,"attempt":%d,"step":"build","sandbox_generation":"sbx-1","requested_profile":%d,`+
		`"actual_runtime":"kata","actual_vmm":%q,"kvm_vm_active":true,"kvm_vcpu_active":true,`+
		`"guest_interfaces":{"values":["lo"]},"guest_routes":{"values":[]},"channel_mode":"ISOLATION_CHANNEL_MODE_NONE",`+
		`"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"}]`,
		b.MemberJobID, b.Attempt, b.Isolation.Profile, hypervisor)
}
