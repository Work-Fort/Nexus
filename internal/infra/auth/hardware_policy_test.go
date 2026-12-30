// SPDX-License-Identifier: Apache-2.0
package auth

import (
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
