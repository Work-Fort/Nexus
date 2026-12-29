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
	"resolved_image_digest": isoString,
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

// IsolationEvidenceFacts is the part of one IsolationEvidence object the validators need (the
// wire check fills it from the typed message, the stored check from strict JSON).
type IsolationEvidenceFacts struct {
	JobID             string
	Attempt           int64
	Step              string
	SandboxGeneration string
	Profile           int64
	RequestedVMM      string
	ConfiguredRuntime string
	ConfiguredVMM     string
	ActualRuntime     string
	ActualVMM         string
	KVMVMActive       bool
	KVMVCPUActive     bool
	Result            int64
	Channel           int64
	EnforcedEndpoint  string
	// ResolvedImageDigest is the host-verified platform-specific OCI manifest digest the sandbox
	// was started from ("sha256:" + 64 lowercase hex); empty means unknown.
	ResolvedImageDigest string
	// GuestInterfaces/GuestRoutes are nil when the field is absent (or null).
	GuestInterfaces *[]string
	GuestRoutes     *[]string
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
func parseIsolationEvidence(raw string) ([]IsolationEvidenceFacts, error) {
	if err := CheckUniqueJSONKeys([]byte(raw)); err != nil {
		return nil, fmt.Errorf("isolation evidence: %v", err)
	}
	var arr []json.RawMessage
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&arr); err != nil || arr == nil || dec.More() {
		return nil, errors.New("isolation evidence is not a JSON array")
	}
	out := make([]IsolationEvidenceFacts, 0, len(arr))
	for i, item := range arr {
		m, err := isoObject(item)
		if err != nil {
			return nil, fmt.Errorf("isolation evidence %d: %v", i, err)
		}
		var ev IsolationEvidenceFacts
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
				case "step":
					ev.Step = s
				case "sandbox_generation":
					ev.SandboxGeneration = s
				case "requested_vmm":
					ev.RequestedVMM = s
				case "configured_runtime":
					ev.ConfiguredRuntime = s
				case "configured_vmm":
					ev.ConfiguredVMM = s
				case "actual_runtime":
					ev.ActualRuntime = s
				case "actual_vmm":
					ev.ActualVMM = s
				case "enforced_inference_endpoint":
					ev.EnforcedEndpoint = s
				case "resolved_image_digest":
					ev.ResolvedImageDigest = s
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
					p, err := strconv.ParseInt(s, 10, 32)
					if err != nil {
						return nil, bad("not an int32")
					}
					n = int32(p)
				}
				ev.Attempt = int64(n)
			case isoList:
				if isoIsNull(v) {
					break
				}
				lm, err := isoObject(v)
				if err != nil {
					return nil, bad("not an object")
				}
				vals := []string{}
				for lk, lv := range lm {
					if lk != "values" {
						return nil, bad(fmt.Sprintf("unknown field %q", lk))
					}
					if !isoIsNull(lv) && json.Unmarshal(lv, &vals) != nil {
						return nil, bad("values is not a list of strings")
					}
				}
				switch name {
				case "guest_interfaces":
					ev.GuestInterfaces = &vals
				case "guest_routes":
					ev.GuestRoutes = &vals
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
				case "channel_mode":
					ev.Channel = n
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
	if err := CheckUniqueJSONKeys([]byte(raw)); err != nil {
		return fmt.Errorf("sink receipt: %v", err)
	}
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
	var evs []IsolationEvidenceFacts
	if a.IsolationEvidence != "" {
		var err error
		if evs, err = parseIsolationEvidence(a.IsolationEvidence); err != nil {
			return invalid("%v", err)
		}
	}
	if done && a.SinkReceipt == "" {
		return invalid("completed without a sink receipt")
	}
	if err := CheckIsolationEvidenceFacts(a.Binding, done, a.FailedPreExecution, a.VerifiedHypervisor, evs); err != nil {
		return invalid("%v", err)
	}
	if a.SinkReceipt != "" {
		if err := validateSinkReceipt(a.SinkReceipt); err != nil {
			return invalid("%v", err)
		}
	}
	return nil
}

// IsolatedLoopbackInterface reports whether a guest interface is loopback.
func IsolatedLoopbackInterface(name string) bool { return strings.TrimSpace(name) == "lo" }

// IsolatedLoopbackRoute reports whether a guest route only reaches loopback: it goes through
// device lo, or its destination is in 127.0.0.0/8 or ::1.
func IsolatedLoopbackRoute(route string) bool {
	f := strings.Fields(route)
	if len(f) == 0 {
		return false
	}
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1] == "lo"
		}
	}
	dst := f[0]
	if (dst == "local" || dst == "broadcast") && len(f) > 1 {
		dst = f[1]
	}
	return strings.HasPrefix(dst, "127.") || dst == "::1" || dst == "::1/128"
}

// isolation profiles and channel modes (workfort.nexus.v1 numbers).
const (
	isoProfileOffline   = 1
	isoProfileInference = 2
	isoChannelNone      = 1
	isoChannelSingle    = 2
)

// CheckIsolationEvidenceFacts checks every evidence entry of an attempt against its binding.
// Each entry is bound to the job and the isolation requirement. A pre-execution failure shows
// no sandbox ran. Passed evidence (and all evidence of a completion, which needs at least one
// entry) must carry the observed execution: the attempt, step and sandbox generation; the
// actual runtime and VMM (matching the configured ones, the required VMM and the verified
// hypervisor); active KVM VM and vCPU; loopback-only guest interfaces and routes (both
// reported); and the channel the profile allows. Request fields alone are not observations.
func CheckIsolationEvidenceFacts(b IsolatedBinding, done, failedPre bool, verifiedHypervisor string, evs []IsolationEvidenceFacts) error {
	vmm := b.Isolation.RequiredVMM
	if done && len(evs) == 0 {
		return errors.New("completed without isolation evidence")
	}
	if done && verifiedHypervisor == "" {
		return errors.New("completed without a verified hypervisor")
	}
	if done && vmm != "" && verifiedHypervisor != vmm {
		return fmt.Errorf("completed on hypervisor %q, required %q", verifiedHypervisor, vmm)
	}
	for _, e := range evs {
		passed := e.Result == isoResultPassed
		switch {
		case e.JobID != b.MemberJobID:
			return fmt.Errorf("isolation evidence is bound to job %q", e.JobID)
		case e.Profile != int64(b.Isolation.Profile) || e.RequestedVMM != vmm:
			return errors.New("isolation evidence does not match the binding's isolation requirement")
		case failedPre && (e.KVMVMActive || e.KVMVCPUActive || e.ActualVMM != "" || e.ActualRuntime != "" ||
			e.SandboxGeneration != "" || passed):
			return errors.New("failed before execution yet the evidence shows a sandbox ran")
		case done && !passed:
			return errors.New("completed with isolation evidence that did not pass verification")
		}
		if !passed {
			continue
		}
		if err := checkObserved(b, verifiedHypervisor, e); err != nil {
			return fmt.Errorf("passed isolation evidence: %v", err)
		}
	}
	return nil
}

func checkObserved(b IsolatedBinding, verifiedHypervisor string, e IsolationEvidenceFacts) error {
	vmm := b.Isolation.RequiredVMM
	switch {
	case b.Attempt < 1 || e.Attempt != int64(b.Attempt):
		return fmt.Errorf("bound to attempt %d, not %d", e.Attempt, b.Attempt)
	case e.Step == "":
		return errors.New("no step")
	case e.SandboxGeneration == "":
		return errors.New("no sandbox generation")
	case !ValidOCIDigest(e.ResolvedImageDigest):
		return fmt.Errorf("resolved image digest %q is not a host-verified sha256 manifest digest", e.ResolvedImageDigest)
	case e.ActualRuntime == "":
		return errors.New("no observed runtime")
	case e.ConfiguredRuntime != "" && e.ActualRuntime != e.ConfiguredRuntime:
		return fmt.Errorf("ran on runtime %q, configured %q", e.ActualRuntime, e.ConfiguredRuntime)
	case e.ActualVMM == "":
		return errors.New("no observed VMM")
	case vmm != "" && e.ActualVMM != vmm:
		return fmt.Errorf("ran on VMM %q, required %q", e.ActualVMM, vmm)
	case e.ConfiguredVMM != "" && e.ActualVMM != e.ConfiguredVMM:
		return fmt.Errorf("ran on VMM %q, configured %q", e.ActualVMM, e.ConfiguredVMM)
	case verifiedHypervisor == "" || verifiedHypervisor != e.ActualVMM:
		return fmt.Errorf("verified hypervisor %q is not the observed VMM %q", verifiedHypervisor, e.ActualVMM)
	case !e.KVMVMActive || !e.KVMVCPUActive:
		return errors.New("no active KVM VM and vCPU observed")
	case e.GuestInterfaces == nil:
		return errors.New("no guest interfaces reported")
	case e.GuestRoutes == nil:
		return errors.New("no guest routes reported")
	}
	for _, i := range *e.GuestInterfaces {
		if !IsolatedLoopbackInterface(i) {
			return fmt.Errorf("guest has non-loopback interface %q", i)
		}
	}
	for _, r := range *e.GuestRoutes {
		if !IsolatedLoopbackRoute(r) {
			return fmt.Errorf("guest has non-loopback route %q", r)
		}
	}
	switch b.Isolation.Profile {
	case isoProfileOffline:
		if e.Channel != isoChannelNone || e.EnforcedEndpoint != "" {
			return errors.New("an offline sandbox must have no channel and no inference endpoint")
		}
	case isoProfileInference:
		if e.Channel != isoChannelSingle || b.Isolation.InferenceEndpoint == "" ||
			e.EnforcedEndpoint != b.Isolation.InferenceEndpoint {
			return errors.New("an inference sandbox must have exactly the bound inference endpoint")
		}
	default:
		return fmt.Errorf("unknown isolation profile %d", b.Isolation.Profile)
	}
	return nil
}
