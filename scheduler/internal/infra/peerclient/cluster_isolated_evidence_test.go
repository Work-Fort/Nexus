package peerclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// A member's attempt record with invalid evidence or an invalid receipt is never conclusive.
func TestIsolatedCallsRefuseInvalidEvidence(t *testing.T) {
	const evidence = `"isolation_evidence":[`
	start := strings.Index(attemptJSON, evidence)
	without := attemptJSON[:start-1] + "}"
	withReceipt := func(rc string) string { return strings.TrimSuffix(attemptJSON, "}") + `,"sink_receipt":` + rc + "}" }
	preExec := strings.Replace(strings.Replace(without, `"job_state":"done"`, `"job_state":"failed","failed_pre_execution":true`, 1),
		`,"verified_hypervisor":"qemu"`, "", 1)
	preExecWith := func(field string) string {
		return strings.TrimSuffix(preExec, "}") + "," + evidence + `{"job_id":"x","requested_profile":1,` + field + `}]}`
	}
	good := `{"type":"blob-store","ref":"u1","digest":"` + strings.Repeat("ab", 32) + `"}`
	for name, tc := range map[string]struct {
		attempt string
		ok      bool
	}{
		"valid":                {attemptJSON, true},
		"valid receipt":        {withReceipt(good), true},
		"arbitrary receipt":    {withReceipt(`{"r":1}`), false},
		"empty receipt":        {withReceipt(`{}`), false},
		"arbitrary evidence":   {strings.Replace(attemptJSON, `"attempt":1,"requested_profile"`, `"r":1,"requested_profile"`, 1), false},
		"wrong job id":         {strings.Replace(attemptJSON, `[{"job_id":"x"`, `[{"job_id":"y"`, 1), false},
		"wrong profile":        {strings.Replace(attemptJSON, `"requested_profile":"ISOLATION_PROFILE_KATA_OFFLINE"`, `"requested_profile":2`, 1), false},
		"missing evidence":     {without, false},
		"failed evidence":      {strings.Replace(attemptJSON, `RESULT_PASSED`, `RESULT_UNSPECIFIED`, 1), false},
		"pre-exec clean":       {preExec, true},
		"pre-exec kvm vm":      {preExecWith(`"kvm_vm_active":true`), false},
		"pre-exec kvm vcpu":    {preExecWith(`"kvm_vcpu_active":true`), false},
		"pre-exec vmm":         {preExecWith(`"actual_vmm":"qemu"`), false},
		"pre-exec passed":      {preExecWith(`"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"`), false},
		"fenced with evidence": {strings.Replace(attemptJSON, `ATTEMPT_STATUS_ADMITTED`, `ATTEMPT_STATUS_FENCED_NEVER_ADMITTED`, 1), false},
	} {
		c := isoServer(t, map[string]func(http.ResponseWriter, string){
			"POST /v1/cluster/placements/v2/isolated/resolve-or-fence": reply(200, `{"outcome":1,"attempt":`+tc.attempt+`}`)})
		_, err := c.ResolveOrFenceIsolated(context.Background(), "m1", isoBinding())
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrIsolatedAnswer)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
