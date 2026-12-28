package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// IsolatedMemberRaw rewrites a head job's raw JSON object so its "id" is the attempt's
// head-scoped member job id (the member's Gate 1 requires raw_job.id == binding.member_job_id).
// Every other value is kept byte for byte; keys are re-encoded in sorted order, so the result
// (and its digest) is deterministic for a given input and member id.
func IsolatedMemberRaw(raw []byte, memberJobID string) ([]byte, error) {
	if err := CheckUniqueJSONKeys(raw); err != nil {
		return nil, &ValidationError{Problems: []string{"raw_job: " + err.Error()}}
	}
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil || m == nil || dec.More() {
		return nil, &ValidationError{Problems: []string{"raw_job: not a single JSON object"}}
	}
	id, err := json.Marshal(memberJobID)
	if err != nil {
		return nil, err
	}
	m["id"] = id
	return json.Marshal(m)
}

// IsolatedRetryableErrorCode reports whether the head retries an admitted attempt that failed
// with code. Only a refusal that provably happened before execution is retried; any other code
// (or none) is no retry.
func IsolatedRetryableErrorCode(code string) bool {
	return code == CodeIsolationUnavailable
}

// IsolatedOutcomeConsistent reports whether a typed outcome goes with the attempt record it
// carries (status, job state and receipts). A contradiction is safe for nothing: the head keeps
// the attempt uncertain. A done attempt must carry a sink receipt, or its completion is never
// adopted.
func IsolatedOutcomeConsistent(outcome string, a StoredIsolatedAttempt) bool {
	if !IsolatedAttemptConsistent(a) {
		return false
	}
	state := strings.ToLower(a.JobState)
	if a.Status == IsolatedAdmitted && state == JobDone.String() && a.SinkReceipt == "" {
		return false
	}
	switch outcome {
	case string(AdmitFenced), string(AdmitRefusedCapacity), string(AdmitRefusedCapability),
		string(ResolveFencedNeverAdmitted): // CancelFencedNeverAdmitted has the same name
		return a.Status == IsolatedFencedNeverAdmitted
	case string(AdmitAdmitted):
		return a.Status == IsolatedAdmitted && !IsolatedStateTerminal(state) && state != ""
	case string(AdmitAlreadyAdmitted):
		return a.Status == IsolatedAdmitted && state != ""
	case string(ResolveAdmittedActive):
		return a.Status == IsolatedAdmitted && state != "" && !IsolatedStateTerminal(state)
	case string(ResolveAdmittedCompleted), string(CancelAlreadyCompleted):
		return a.Status == IsolatedAdmitted && state == JobDone.String()
	case string(ResolveAdmittedTerminal), string(CancelAlreadyTerminal):
		return a.Status == IsolatedAdmitted && IsolatedStateTerminal(state) && state != JobDone.String()
	case string(CancelRequested):
		return a.Status == IsolatedAdmitted && state != "" && state != JobDone.String()
	}
	return false
}

// IsolatedAttemptCompleted reports whether an attempt record is an adoptable completion: an
// admitted, done, strictly valid attempt with a strictly valid sink receipt.
func IsolatedAttemptCompleted(a StoredIsolatedAttempt) bool {
	return ValidateStoredIsolatedAttempt(a) == nil && a.Status == IsolatedAdmitted && strings.ToLower(a.JobState) == JobDone.String() && a.SinkReceipt != ""
}

// ErrIsolatedCompleted: the head job already completed; nothing more is dispatched.
var ErrIsolatedCompleted = fmt.Errorf("isolated head: the job already completed")
