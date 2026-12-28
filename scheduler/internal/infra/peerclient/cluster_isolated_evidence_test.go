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
	const receipt = `"sink_receipt":{"type":"blob-store","ref":"u1","digest":"abababababababababababababababababababababababababababababababab"},`
	withReceipt := func(rc string) string {
		return strings.Replace(attemptJSON, receipt, `"sink_receipt":`+rc+",", 1)
	}
	rep := func(old, new string) string { return strings.Replace(attemptJSON, old, new, 1) }
	preExec := strings.Replace(strings.Replace(strings.Replace(without, `"job_state":"done"`, `"job_state":"failed","failed_pre_execution":true`, 1),
		`,"verified_hypervisor":"qemu"`, "", 1), ","+strings.TrimSuffix(receipt, ","), "", 1)
	preExecWith := func(field string) string {
		return strings.TrimSuffix(preExec, "}") + "," + evidence + `{"job_id":"x","requested_profile":1,` + field + `}]}`
	}
	good := `{"type":"blob-store","ref":"u2","digest":"` + strings.Repeat("cd", 32) + `"}`
	withVMM := strings.Replace(strings.Replace(attemptJSON, `"isolation":{"profile":"ISOLATION_PROFILE_KATA_OFFLINE"}`,
		`"isolation":{"profile":"ISOLATION_PROFILE_KATA_OFFLINE","required_vmm":"qemu"}`, 1),
		`"requested_profile":"ISOLATION_PROFILE_KATA_OFFLINE",`, `"requested_profile":"ISOLATION_PROFILE_KATA_OFFLINE","requested_vmm":"qemu",`, 1)
	preExecState := func(state string) string {
		return strings.Replace(preExec, `"job_state":"failed"`, state, 1)
	}
	for name, tc := range map[string]struct {
		attempt string
		ok      bool
	}{
		"valid":                {attemptJSON, true},
		"valid receipt":        {withReceipt(good), true},
		"arbitrary receipt":    {withReceipt(`{"r":1}`), false},
		"empty receipt":        {withReceipt(`{}`), false},
		"arbitrary evidence":   {strings.Replace(attemptJSON, `"attempt":1,"step"`, `"r":1,"step"`, 1), false},
		"wrong job id":         {strings.Replace(attemptJSON, `[{"job_id":"x"`, `[{"job_id":"y"`, 1), false},
		"wrong profile":        {strings.Replace(attemptJSON, `"requested_profile":"ISOLATION_PROFILE_KATA_OFFLINE"`, `"requested_profile":2`, 1), false},
		"missing evidence":     {without, false},
		"failed evidence":      {strings.Replace(attemptJSON, `RESULT_PASSED`, `RESULT_UNSPECIFIED`, 1), false},
		"pre-exec clean":       {preExec, true},
		"pre-exec kvm vm":      {preExecWith(`"kvm_vm_active":true`), false},
		"pre-exec kvm vcpu":    {preExecWith(`"kvm_vcpu_active":true`), false},
		"pre-exec vmm":         {preExecWith(`"actual_vmm":"qemu"`), false},
		"pre-exec passed":      {preExecWith(`"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"`), false},
		"done with error code": {strings.Replace(attemptJSON, `"job_state":"done"`, `"job_state":"done","error_code":"boom"`, 1), false},
		"pre-exec pending":     {preExecState(`"job_state":"pending"`), false},
		"pre-exec running":     {preExecState(`"job_state":"running"`), false},
		"pre-exec cancelled":   {preExecState(`"job_state":"cancelled"`), false},
		"pre-exec no state":    {strings.Replace(preExec, `"job_state":"failed",`, ``, 1), false},
		"required vmm":         {withVMM, true},
		"hypervisor not vmm":   {strings.Replace(withVMM, `"verified_hypervisor":"qemu"`, `"verified_hypervisor":"clh"`, 1), false},
		"actual vmm not vmm":   {strings.Replace(withVMM, `"actual_vmm":"qemu"`, `"actual_vmm":"clh"`, 1), false},
		"done no receipt":      {strings.Replace(attemptJSON, receipt, "", 1), false},
		"bare passed": {attemptJSON[:start] +
			`"isolation_evidence":[{"job_id":"x","attempt":1,"requested_profile":1,"verification_result":1}]}`, false},
		"wrong attempt":         {rep(`"attempt":1,"step"`, `"attempt":2,"step"`), false},
		"no step":               {rep(`"step":"build",`, ``), false},
		"no sandbox generation": {rep(`"sandbox_generation":"sbx-1",`, ``), false},
		"no actual runtime":     {rep(`"actual_runtime":"kata",`, ``), false},
		"no actual vmm":         {rep(`"actual_vmm":"qemu",`, ``), false},
		"kvm vm inactive":       {rep(`"kvm_vm_active":true`, `"kvm_vm_active":false`), false},
		"kvm vcpu inactive":     {rep(`"kvm_vcpu_active":true`, `"kvm_vcpu_active":false`), false},
		"eth0 interface":        {rep(`["lo"]`, `["lo","eth0"]`), false},
		"default route":         {rep(`["127.0.0.0/8 dev lo"]`, `["default via 10.0.0.1 dev eth0"]`), false},
		"no guest routes":       {rep(`"guest_routes":{"values":["127.0.0.0/8 dev lo"]},`, ``), false},
		"wrong channel":         {rep(`CHANNEL_MODE_NONE`, `CHANNEL_MODE_SINGLE_ENDPOINT`), false},
		"offline with endpoint": {rep(`"channel_mode"`, `"enforced_inference_endpoint":"http://x","channel_mode"`), false},
		"hypervisor not actual": {rep(`"verified_hypervisor":"qemu"`, `"verified_hypervisor":"clh"`), false},
		"pre-exec runtime":      {preExecWith(`"actual_runtime":"kata"`), false},
		"pre-exec sandbox":      {preExecWith(`"sandbox_generation":"g"`), false},
		"fenced with evidence":  {strings.Replace(attemptJSON, `ATTEMPT_STATUS_ADMITTED`, `ATTEMPT_STATUS_FENCED_NEVER_ADMITTED`, 1), false},
	} {
		c := isoServer(t, map[string]func(http.ResponseWriter, string){
			"POST /v1/cluster/placements/v2/isolated/resolve-or-fence": reply(200, `{"outcome":1,"attempt":`+tc.attempt+`}`)})
		_, err := c.ResolveOrFenceIsolated(context.Background(), "m1", isoBinding())
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrIsolatedAnswer)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A member answer that names a field twice, or once in each spelling, is never decoded.
func TestIsolatedCallsRefuseDuplicateKeys(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate outcome": `{"outcome":1,"outcome":2,"attempt":` + attemptJSON + `}`,
		"aliased attempt":   `{"outcome":1,"attempt":` + attemptJSON + `,"otherAttempts":[],"other_attempts":[]}`,
		"nested duplicate":  `{"outcome":1,"attempt":` + strings.Replace(attemptJSON, `"job_state":"done"`, `"job_state":"failed","job_state":"done"`, 1) + `}`,
		"nested alias":      `{"outcome":1,"attempt":` + strings.Replace(attemptJSON, `"job_state":"done"`, `"jobState":"failed","job_state":"done"`, 1) + `}`,
	} {
		c := isoServer(t, map[string]func(http.ResponseWriter, string){
			"POST /v1/cluster/placements/v2/isolated/resolve-or-fence": reply(200, body)})
		_, err := c.ResolveOrFenceIsolated(context.Background(), "m1", isoBinding())
		if !errors.Is(err, ErrIsolatedAnswer) || !strings.Contains(err.Error(), "duplicate JSON key") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
