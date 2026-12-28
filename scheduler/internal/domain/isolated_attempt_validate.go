package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrInvalidStoredIsolatedAttempt: a stored (or answered) attempt record contradicts itself, its
// binding, or carries evidence or a sink receipt that is not strictly valid.
var ErrInvalidStoredIsolatedAttempt = errors.New("isolated placement: invalid attempt record")

// isolation evidence enum names and their numbers (workfort.nexus.v1), with the largest known
// number; anything else is refused.
var (
	isoProfileNames = map[string]int64{"ISOLATION_PROFILE_UNSPECIFIED": 0,
		"ISOLATION_PROFILE_KATA_OFFLINE": 1, "ISOLATION_PROFILE_KATA_INFERENCE": 2}
	isoResultNames = map[string]int64{"ISOLATION_VERIFICATION_RESULT_UNSPECIFIED": 0,
		"ISOLATION_VERIFICATION_RESULT_PASSED": 1, "ISOLATION_VERIFICATION_RESULT_FAILED": 2}
	isoChannelNames = map[string]int64{"ISOLATION_CHANNEL_MODE_UNSPECIFIED": 0,
		"ISOLATION_CHANNEL_MODE_NONE": 1, "ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT": 2}
	isoCleanupNames = map[string]int64{"ISOLATION_CLEANUP_STATUS_UNSPECIFIED": 0,
		"ISOLATION_CLEANUP_STATUS_PENDING": 1, "ISOLATION_CLEANUP_STATUS_VERIFIED": 2,
		"ISOLATION_CLEANUP_STATUS_FAILED": 3}
)

const isoResultPassed = 1

type isoFieldKind int

const (
	isoString isoFieldKind = iota
	isoBool
	isoInt32
	isoList
	isoEnumProfile
	isoEnumResult
	isoEnumChannel
	isoEnumCleanup
)

// isoEvidenceFields: every IsolationEvidence field (proto name), with its kind. The JSON name
// (lowerCamelCase) is accepted too, as ProtoJSON does.
var isoEvidenceFields = map[string]isoFieldKind{
	"job_id": isoString, "attempt": isoInt32, "step": isoString, "sandbox_generation": isoString,
	"requested_profile": isoEnumProfile, "requested_vmm": isoString,
	"configured_runtime": isoString, "configured_vmm": isoString,
	"actual_runtime": isoString, "actual_vmm": isoString,
	"kvm_vm_active": isoBool, "kvm_vcpu_active": isoBool, "kernel_identity": isoString,
	"guest_interfaces": isoList, "guest_routes": isoList, "effective_exports": isoList,
	"channel_mode": isoEnumChannel, "verified_at": isoString,
	"verification_result": isoEnumResult, "verification_detail": isoString,
	"cleanup_status": isoEnumCleanup, "cleanup_at": isoString, "cleanup_detail": isoString,
	"enforced_inference_endpoint": isoString, "channel_detail": isoString,
}

// isoJSONName is the lowerCamelCase JSON name of a proto field name.
func isoJSONName(name string) string {
	parts := strings.Split(name, "_")
	for i := 1; i < len(parts); i++ {
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	return strings.Join(parts, "")
}

var isoEvidenceAliases = func() map[string]string {
	m := make(map[string]string, 2*len(isoEvidenceFields))
	for k := range isoEvidenceFields {
		m[k] = k
		m[isoJSONName(k)] = k
	}
	return m
}()

// isolationEvidence is the part of one IsolationEvidence object the validator needs.
type isolationEvidence struct {
	JobID         string
	Profile       int64
	RequestedVMM  string
	ActualVMM     string
	KVMVMActive   bool
	KVMVCPUActive bool
	Result        int64
}

func isoObject(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	if dec.More() {
		return nil, errors.New("trailing data")
	}
	return m, nil
}

func isoIsNull(v json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(v), []byte("null")) }

func isoEnum(v json.RawMessage, names map[string]int64) (int64, error) {
	if isoIsNull(v) {
		return 0, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err == nil {
		n, ok := names[s]
		if !ok {
			return 0, fmt.Errorf("unknown enum value %q", s)
		}
		return n, nil
	}
	var n int64
	if err := json.Unmarshal(v, &n); err != nil {
		return 0, errors.New("not an enum")
	}
	for _, k := range names {
		if k == n {
			return n, nil
		}
	}
	return 0, fmt.Errorf("unknown enum number %d", n)
}

// parseIsolationEvidence strictly parses the stored evidence: a JSON array of IsolationEvidence
// objects with no unknown, duplicated or mistyped field and no unknown enum value.
func parseIsolationEvidence(raw string) ([]isolationEvidence, error) {
	var arr []json.RawMessage
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&arr); err != nil || arr == nil || dec.More() {
		return nil, errors.New("isolation evidence is not a JSON array")
	}
	out := make([]isolationEvidence, 0, len(arr))
	for i, item := range arr {
		m, err := isoObject(item)
		if err != nil {
			return nil, fmt.Errorf("isolation evidence %d: %v", i, err)
		}
		var ev isolationEvidence
		seen := map[string]bool{}
		for key, v := range m {
			name, ok := isoEvidenceAliases[key]
			if !ok {
				return nil, fmt.Errorf("isolation evidence %d: unknown field %q", i, key)
			}
			if seen[name] {
				return nil, fmt.Errorf("isolation evidence %d: field %q given twice", i, name)
			}
			seen[name] = true
			bad := func(what string) error { return fmt.Errorf("isolation evidence %d: %s: %s", i, name, what) }
			switch isoEvidenceFields[name] {
			case isoString:
				var s string
				if !isoIsNull(v) && json.Unmarshal(v, &s) != nil {
					return nil, bad("not a string")
				}
				switch name {
				case "job_id":
					ev.JobID = s
				case "requested_vmm":
					ev.RequestedVMM = s
				case "actual_vmm":
					ev.ActualVMM = s
				}
			case isoBool:
				var b bool
				if !isoIsNull(v) && json.Unmarshal(v, &b) != nil {
					return nil, bad("not a bool")
				}
				if name == "kvm_vm_active" {
					ev.KVMVMActive = b
				} else {
					ev.KVMVCPUActive = b
				}
			case isoInt32:
				if isoIsNull(v) {
					break
				}
				var n int32
				if json.Unmarshal(v, &n) != nil {
					var s string
					if json.Unmarshal(v, &s) != nil {
						return nil, bad("not an int32")
					}
					if _, err := strconv.ParseInt(s, 10, 32); err != nil {
						return nil, bad("not an int32")
					}
				}
			case isoList:
				if isoIsNull(v) {
					break
				}
				lm, err := isoObject(v)
				if err != nil {
					return nil, bad("not an object")
				}
				for lk, lv := range lm {
					if lk != "values" {
						return nil, bad(fmt.Sprintf("unknown field %q", lk))
					}
					var vals []string
					if !isoIsNull(lv) && json.Unmarshal(lv, &vals) != nil {
						return nil, bad("values is not a list of strings")
					}
				}
			default:
				names := map[isoFieldKind]map[string]int64{isoEnumProfile: isoProfileNames,
					isoEnumResult: isoResultNames, isoEnumChannel: isoChannelNames,
					isoEnumCleanup: isoCleanupNames}[isoEvidenceFields[name]]
				n, err := isoEnum(v, names)
				if err != nil {
					return nil, bad(err.Error())
				}
				switch name {
				case "requested_profile":
					ev.Profile = n
				case "verification_result":
					ev.Result = n
				}
			}
		}
		out = append(out, ev)
	}
	return out, nil
}

// validateSinkReceipt strictly parses an OutputSinkReceipt: a JSON object with exactly a
// non-empty type, a non-empty ref and a lowercase hex SHA-256 digest.
func validateSinkReceipt(raw string) error {
	m, err := isoObject([]byte(raw))
	if err != nil {
		return fmt.Errorf("sink receipt: %v", err)
	}
	vals := map[string]string{}
	for k, v := range m {
		switch k {
		case "type", "ref", "digest":
		default:
			return fmt.Errorf("sink receipt: unknown field %q", k)
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			return fmt.Errorf("sink receipt: %s is not a string", k)
		}
		vals[k] = s
	}
	if vals["type"] == "" || vals["ref"] == "" || len(vals["digest"]) != 64 ||
		strings.Trim(vals["digest"], "0123456789abcdef") != "" {
		return errors.New("sink receipt needs a type, a ref and a lowercase hex sha256 digest")
	}
	return nil
}

// ValidateStoredIsolatedAttempt strictly validates an attempt record against its own binding:
// a fence carries no admitted-only field; a pre-execution failure is failed and shows no sandbox
// ran; a completion has no error code and only passed evidence bound to its job and isolation
// requirement (and its VMM, when one is required); evidence and receipts parse strictly.
func ValidateStoredIsolatedAttempt(a StoredIsolatedAttempt) error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: attempt %d (%s): %s", ErrInvalidStoredIsolatedAttempt, a.Binding.Attempt,
			a.Binding.MemberJobID, fmt.Sprintf(format, args...))
	}
	switch a.CleanupStatus {
	case "", CleanupUnknown, CleanupPending, CleanupVerified, CleanupFailed:
	default:
		return invalid("unknown cleanup status %q", a.CleanupStatus)
	}
	state := strings.ToLower(a.JobState)
	switch a.Status {
	case IsolatedFencedNeverAdmitted:
		if a.JobState != "" || a.ErrorCode != "" || a.FailedPreExecution ||
			(a.CleanupStatus != "" && a.CleanupStatus != CleanupUnknown) ||
			a.IsolationEvidence != "" || a.SinkReceipt != "" || a.VerifiedHypervisor != "" {
			return invalid("a fenced attempt carries admitted-only fields")
		}
		return nil
	case IsolatedAdmitted:
	default:
		return invalid("unknown status %q", a.Status)
	}
	if a.JobState != "" {
		if _, err := ParseJobState(state); err != nil {
			return invalid("unknown job state %q", a.JobState)
		}
	}
	done := state == JobDone.String()
	if a.FailedPreExecution && (state != JobFailed.String() || a.SinkReceipt != "" || a.VerifiedHypervisor != "") {
		return invalid("failed before execution yet is not failed or ran")
	}
	if done && a.ErrorCode != "" {
		return invalid("completed with error code %q", a.ErrorCode)
	}
	vmm := a.Binding.Isolation.RequiredVMM
	if done && vmm != "" && a.VerifiedHypervisor != "" && a.VerifiedHypervisor != vmm {
		return invalid("completed on hypervisor %q, required %q", a.VerifiedHypervisor, vmm)
	}
	var evs []isolationEvidence
	if a.IsolationEvidence != "" {
		var err error
		if evs, err = parseIsolationEvidence(a.IsolationEvidence); err != nil {
			return invalid("%v", err)
		}
	}
	if done && len(evs) == 0 {
		return invalid("completed without isolation evidence")
	}
	for _, e := range evs {
		passed := e.Result == isoResultPassed
		switch {
		case e.JobID != a.Binding.MemberJobID:
			return invalid("isolation evidence is bound to job %q", e.JobID)
		case e.Profile != int64(a.Binding.Isolation.Profile) || e.RequestedVMM != vmm:
			return invalid("isolation evidence does not match the binding's isolation requirement")
		case a.FailedPreExecution && (e.KVMVMActive || e.KVMVCPUActive || e.ActualVMM != "" || passed):
			return invalid("failed before execution yet the evidence shows a sandbox ran")
		case done && !passed:
			return invalid("completed with isolation evidence that did not pass verification")
		case done && vmm != "" && e.ActualVMM != "" && e.ActualVMM != vmm:
			return invalid("completed on VMM %q, required %q", e.ActualVMM, vmm)
		}
	}
	if a.SinkReceipt != "" {
		if err := validateSinkReceipt(a.SinkReceipt); err != nil {
			return invalid("%v", err)
		}
	}
	return nil
}
