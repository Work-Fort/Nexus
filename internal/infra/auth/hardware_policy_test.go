// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"reflect"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestHardwarePolicyLoadValidation(t *testing.T) {
	for name, limits := range map[string]string{
		"unknown job class":        `{"job_device_classes": ["tpu"]}`,
		"unknown vm class":         `{"vm_device_classes": ["GPU"]}`,
		"unknown persistent class": `{"allow_persistent_hardware": true, "persistent_device_classes": ["fpga"]}`,
		"negative cap":             `{"allow_persistent_hardware": true, "max_persistent_hardware_vms": -1}`,
	} {
		_, err := ParsePolicy([]byte(`{"nexus": [{"principals": ["a"], "capabilities": ["vm:launch"], "limits": ` + limits + `}]}`))
		if err == nil {
			t.Errorf("%s: policy loaded, want an error", name)
		}
	}
	if _, err := ParsePolicy([]byte(`{"nexus": [{"principals": ["a"], "capabilities": ["vm:launch"], "limits":
		{"job_device_classes": ["gpu", "npu", "rdma", "device"], "vm_device_classes": ["gpu"],
		 "allow_persistent_hardware": true, "persistent_device_classes": ["rdma"], "max_persistent_hardware_vms": 1}}]}`)); err != nil {
		t.Fatalf("valid hardware policy: %v", err)
	}
}

func TestHardwarePolicyMergeNoCrossTypeWidening(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["a"], "capabilities": ["build:submit"], "limits": {"job_device_classes": ["gpu", "npu"]}},
		{"principals": ["a"], "capabilities": ["vm:launch"], "limits": {"vm_device_classes": ["rdma"]}},
		{"principals": ["a"], "capabilities": ["vm:read"], "limits": {"persistent_device_classes": ["gpu"], "max_persistent_hardware_vms": 9}},
		{"principals": ["a"], "capabilities": ["vm:exec"], "limits": {"allow_persistent_hardware": true, "persistent_device_classes": ["npu"], "max_persistent_hardware_vms": 2}},
		{"principals": ["a"], "capabilities": ["vm:logs"], "limits": {"allow_persistent_hardware": true, "persistent_device_classes": ["rdma"], "max_persistent_hardware_vms": 3}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	lim, matched := pe.EffectiveLimits(Principal{Subject: "a"})
	if !matched {
		t.Fatal("no match")
	}
	if want := []domain.DeviceClass{"gpu", "npu"}; !reflect.DeepEqual(lim.JobDeviceClasses, want) {
		t.Errorf("job classes = %v, want %v", lim.JobDeviceClasses, want)
	}
	if want := []domain.DeviceClass{"rdma"}; !reflect.DeepEqual(lim.VMDeviceClasses, want) {
		t.Errorf("vm classes = %v, want %v (a job grant must not widen VMs)", lim.VMDeviceClasses, want)
	}
	// The rule without allow_persistent_hardware contributes neither classes nor its cap.
	if want := []domain.DeviceClass{"npu", "rdma"}; !lim.AllowPersistentHardware || !reflect.DeepEqual(lim.PersistentDeviceClasses, want) {
		t.Errorf("persistent = %v %v, want true %v", lim.AllowPersistentHardware, lim.PersistentDeviceClasses, want)
	}
	if lim.MaxPersistentHardwareVMs != 3 {
		t.Errorf("max_persistent_hardware_vms = %d, want 3 (largest of the allowing rules)", lim.MaxPersistentHardwareVMs)
	}

	// mergeCap: one allowing rule without a cap lifts it.
	pe, err = ParsePolicy([]byte(`{"nexus": [
		{"principals": ["a"], "capabilities": ["vm:exec"], "limits": {"allow_persistent_hardware": true, "max_persistent_hardware_vms": 2}},
		{"principals": ["a"], "capabilities": ["vm:logs"], "limits": {"allow_persistent_hardware": true}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if lim, _ := pe.EffectiveLimits(Principal{Subject: "a"}); lim.MaxPersistentHardwareVMs != 0 {
		t.Errorf("merged cap = %d, want 0 (unlimited)", lim.MaxPersistentHardwareVMs)
	}
}

func TestHardwarePolicyWidening(t *testing.T) {
	base := NexusPolicyLimits{
		JobDeviceClasses: []domain.DeviceClass{"gpu"}, VMDeviceClasses: []domain.DeviceClass{"device"},
		AllowPersistentHardware: true, PersistentDeviceClasses: []domain.DeviceClass{"rdma"}, MaxPersistentHardwareVMs: 1,
	}
	with := func(f func(*NexusPolicyLimits)) NexusPolicyLimits {
		l := base
		f(&l)
		return l
	}
	for want, after := range map[string]NexusPolicyLimits{
		"job_device_classes":          with(func(l *NexusPolicyLimits) { l.JobDeviceClasses = []domain.DeviceClass{"gpu", "npu"} }),
		"vm_device_classes":           with(func(l *NexusPolicyLimits) { l.VMDeviceClasses = []domain.DeviceClass{"gpu"} }),
		"persistent_device_classes":   with(func(l *NexusPolicyLimits) { l.PersistentDeviceClasses = []domain.DeviceClass{"rdma", "gpu"} }),
		"max_persistent_hardware_vms": with(func(l *NexusPolicyLimits) { l.MaxPersistentHardwareVMs = 0 }),
	} {
		if got := widenedLimit(base, after); got != want {
			t.Errorf("widenedLimit = %q, want %q", got, want)
		}
	}
	if got := widenedLimit(with(func(l *NexusPolicyLimits) { l.AllowPersistentHardware = false }), base); got != "allow_persistent_hardware" {
		t.Errorf("first allow_persistent_hardware: widenedLimit = %q", got)
	}
	if got := widenedLimit(base, with(func(l *NexusPolicyLimits) { l.JobDeviceClasses = nil })); got != "" {
		t.Errorf("narrowing: widenedLimit = %q, want none", got)
	}
}

// Hardware limits are opt-in for the whole policy, and setting one to an empty
// value opts in too.
func TestHasHardwareRestrictions(t *testing.T) {
	for limits, want := range map[string]bool{
		`{}`:                                     false,
		`{"max_vms": 2, "allow_root": true}`:     false,
		`{"allow_do_not_reap": true}`:            false,
		`{"job_device_classes": null}`:           false,
		`{"job_device_classes": ["gpu"]}`:        true,
		`{"vm_device_classes": []}`:              true,
		`{"persistent_device_classes": ["npu"]}`: true,
		`{"allow_persistent_hardware": false}`:   true,
		`{"max_persistent_hardware_vms": 0}`:     true,
	} {
		pe, err := ParsePolicy([]byte(`{"nexus": [
			{"principals": ["a"], "capabilities": ["vm:launch"]},
			{"principals": ["b"], "capabilities": ["vm:launch"], "limits": ` + limits + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := pe.HasHardwareRestrictions(); got != want {
			t.Errorf("%s: HasHardwareRestrictions = %v, want %v", limits, got, want)
		}
		lim, _ := pe.EffectiveLimits(Principal{Subject: "a"})
		if open := reflect.DeepEqual(lim.VMDeviceClasses, domain.PolicyDeviceClasses); open == want {
			t.Errorf("%s: vm classes of an unlimited rule = %v", limits, lim.VMDeviceClasses)
		}
	}
	var none *PolicyEngine
	if none.HasHardwareRestrictions() {
		t.Error("nil engine restricts hardware")
	}
}

// Under an opted-in policy a "*" rule grants all hardware, unless it sets any
// hardware limit itself: then it grants exactly those.
func TestWildcardRuleHardwareLimits(t *testing.T) {
	limitsOf := func(adminLimits string) NexusPolicyLimits {
		t.Helper()
		pe, err := ParsePolicy([]byte(`{"nexus": [
			{"principals": ["admin"], "capabilities": ["*"], "limits": ` + adminLimits + `},
			{"principals": ["admin", "dev"], "capabilities": ["build:submit"],
				"limits": {"allow_persistent_hardware": true, "max_persistent_hardware_vms": 1}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		lim, _ := pe.EffectiveLimits(Principal{Subject: "admin"})
		return lim
	}
	all := domain.PolicyDeviceClasses
	lim := limitsOf(`{"max_vms": 3}`)
	if !reflect.DeepEqual(lim.JobDeviceClasses, all) || !reflect.DeepEqual(lim.VMDeviceClasses, all) ||
		!lim.AllowPersistentHardware || !reflect.DeepEqual(lim.PersistentDeviceClasses, all) || lim.MaxPersistentHardwareVMs != 0 {
		t.Errorf("wildcard without hardware limits = %+v, want all hardware", lim)
	}
	if lim.MaxVMs != 0 || lim.AllowRoot {
		t.Errorf("other limits changed: %+v", lim)
	}
	lim = limitsOf(`{"job_device_classes": ["gpu"]}`)
	if !reflect.DeepEqual(lim.JobDeviceClasses, []domain.DeviceClass{"gpu"}) || lim.VMDeviceClasses != nil || lim.PersistentDeviceClasses != nil {
		t.Errorf("explicit wildcard limits = %+v, want gpu jobs only", lim)
	}
	if lim = limitsOf(`{"allow_persistent_hardware": false}`); lim.JobDeviceClasses != nil || lim.VMDeviceClasses != nil {
		t.Errorf("explicit false on a wildcard rule = %+v, want no hardware", lim)
	}
}

// A delegated admin can't open hardware by removing the policy's last hardware
// limit, nor touch an explicitly empty one on a super-admin rule.
func TestDelegatedHardwareOptInCannotBeUndone(t *testing.T) {
	policy := func(admin, dev, other string) []byte {
		return []byte(`{"nexus": [
			{"principals": ["root"], "capabilities": ["*"], "limits": ` + admin + `},
			{"principals": ["opsbot"], "capabilities": ["policy:delegate"]},
			{"principals": ["dev"], "capabilities": ["build:submit"], "limits": ` + dev + `},
			{"principals": ["other"], "capabilities": ["build:submit"], "limits": ` + other + `}]}`)
	}
	const jobs, none = `{"job_device_classes": ["gpu"]}`, `{}`
	for name, tc := range map[string]struct {
		old, new []byte
		refused  bool
	}{
		"remove the last limit":              {policy(none, jobs, none), policy(none, none, none), true},
		"empty the last limit":               {policy(none, jobs, none), policy(none, `{"job_device_classes": []}`, none), false},
		"grant hardware to a limited rule":   {policy(none, jobs, none), policy(none, jobs, jobs), true},
		"opt in":                             {policy(none, none, none), policy(none, jobs, none), false},
		"drop an empty limit from a \"*\"":   {policy(`{"vm_device_classes": []}`, jobs, none), policy(none, jobs, none), true},
		"add an empty limit to a \"*\" rule": {policy(none, jobs, none), policy(`{"vm_device_classes": []}`, jobs, none), true},
	} {
		err := CheckDelegatedPolicyChange(tc.old, tc.new, nil, []string{"opsbot"})
		if errors.Is(err, ErrDelegatedPolicyChange) != tc.refused || (err != nil) != tc.refused {
			t.Errorf("%s: err = %v, want refused = %v", name, err, tc.refused)
		}
	}
}
