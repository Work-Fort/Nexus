package service_test

import (
	"fmt"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// validReceipt is a strictly valid OutputSinkReceipt.
const validReceipt = `{"type":"blob-store","ref":"upload-1","digest":"abababababababababababababababababababababababababababababababab"}`

// passedEvidence is strictly valid ProtoJSON evidence, bound to b, that passed verification.
func passedEvidence(b domain.IsolatedBinding) string {
	return fmt.Sprintf(`[{"job_id":%q,"attempt":%d,"requested_profile":%d,"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"}]`,
		b.MemberJobID, b.Attempt, b.Isolation.Profile)
}
