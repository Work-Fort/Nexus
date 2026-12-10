// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func minimalTestPolicy() *Policy {
	return &Policy{
		Tools:           map[string]Tool{"noop": {Argv: []string{"/bin/true"}}},
		BackgroundSlots: 1,
		BackgroundTools: []string{"noop"},
		DefaultTopic:    "nexus",
		DefaultGuards:   Guards{MinMemAvailableGiB: 6, StepTimeoutMin: 60, JobTimeoutMin: 120},
	}
}

func TestParseJob_HardwareRequirementsAndNoImplicitNPU(t *testing.T) {
	t.Parallel()
	pol := minimalTestPolicy()

	raw := `{
		"owner": "alice",
		"lane": "background",
		"device_classes": ["gpu", "rdma", "gpu"],
		"capabilities": ["amdgpu", "rdma_ucm", "amdgpu"],
		"steps": [{"tool": "noop"}]
	}`
	spec, err := ParseJob([]byte(raw), pol)
	if err != nil {
		t.Fatalf("ParseJob: %v", err)
	}
	if len(spec.DeviceClasses) != 2 || spec.DeviceClasses[0] != rootdomain.DeviceClassGPU || spec.DeviceClasses[1] != rootdomain.DeviceClassRDMA {
		t.Fatalf("DeviceClasses = %v, want [gpu rdma] (and no implicit npu)", spec.DeviceClasses)
	}
	if len(spec.Capabilities) != 2 || spec.Capabilities[0] != "amdgpu" || spec.Capabilities[1] != "rdma_ucm" {
		t.Fatalf("Capabilities = %v, want [amdgpu rdma_ucm]", spec.Capabilities)
	}

	// Reject unknown device class.
	badClass := `{"owner":"alice","lane":"background","device_classes":["tpu"],"steps":[{"tool":"noop"}]}`
	if _, err := ParseJob([]byte(badClass), pol); err == nil || !strings.Contains(err.Error(), "unsupported device class") {
		t.Fatalf("expected unsupported device class error, got %v", err)
	}

	// Reject malformed capability name.
	badCap := `{"owner":"alice","lane":"background","capabilities":["bad cap"],"steps":[{"tool":"noop"}]}`
	if _, err := ParseJob([]byte(badCap), pol); err == nil || !strings.Contains(err.Error(), "invalid capability name") {
		t.Fatalf("expected invalid capability name error, got %v", err)
	}
}

func TestParsePlaced_HardwareRequirementsPropagateToMemberDoc(t *testing.T) {
	t.Parallel()
	pol := minimalTestPolicy()

	raw := `{
		"owner": "bob",
		"place": {
			"selector": "role=worker",
			"device_classes": ["npu", "gpu"],
			"capabilities": ["amdxdna"]
		},
		"lane": "background",
		"steps": [{"tool": "noop"}]
	}`
	spec, err := ParsePlaced([]byte(raw), pol, false)
	if err != nil {
		t.Fatalf("ParsePlaced: %v", err)
	}
	if spec.Place == nil {
		t.Fatal("expected non-nil Place")
	}
	if len(spec.Place.DeviceClasses) != 2 || spec.Place.DeviceClasses[0] != rootdomain.DeviceClassNPU {
		t.Fatalf("Place.DeviceClasses = %v, want [npu gpu]", spec.Place.DeviceClasses)
	}
	if len(spec.Place.Capabilities) != 1 || spec.Place.Capabilities[0] != "amdxdna" {
		t.Fatalf("Place.Capabilities = %v, want [amdxdna]", spec.Place.Capabilities)
	}

	memberBytes := spec.Place.MemberDoc("m-1")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(memberBytes, &doc); err != nil {
		t.Fatalf("unmarshal MemberDoc: %v", err)
	}
	if _, ok := doc["device_classes"]; !ok {
		t.Fatal("MemberDoc missing device_classes")
	}
	if _, ok := doc["capabilities"]; !ok {
		t.Fatal("MemberDoc missing capabilities")
	}
	parsedMember, err := ParseJob(memberBytes, pol)
	if err != nil {
		t.Fatalf("ParseJob(MemberDoc): %v", err)
	}
	if len(parsedMember.DeviceClasses) != 2 || len(parsedMember.Capabilities) != 1 {
		t.Fatalf("unexpected member parsed requirements: %+v / %+v", parsedMember.DeviceClasses, parsedMember.Capabilities)
	}
}
