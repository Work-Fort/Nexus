// SPDX-License-Identifier: Apache-2.0
package mcp_test

import (
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// vm_create refuses unknown and policy-only device classes before creating anything.
func TestVMCreateRefusesBadDeviceClasses(t *testing.T) {
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	nexusmcp.RegisterTools(s, &app.VMService{}, nil)
	for _, bad := range []string{"tpu", "device"} {
		out, failed := callTool(t, s, "vm_create", map[string]any{"name": "x", "memory_mib": 512, "device_classes": []string{bad}})
		if !failed || !strings.Contains(out, "device_classes") {
			t.Errorf("class %q: failed=%t %s", bad, failed, out)
		}
	}
}

// vm_get and vm_list return the hardware object, without host paths, and
// vm_list hardware=true lists only hardware VMs.
func TestVMToolsReturnHardware(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctx := t.Context()
	now := time.Now().UTC()
	for _, vm := range []*domain.VM{
		{ID: "vmgpu", Name: "gpu", Image: "alpine", Runtime: "runc", State: domain.VMStateStopped, MemoryMiB: 512, RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
			DeviceClasses: []domain.DeviceClass{domain.DeviceClassGPU}, CreatedAt: now},
		{ID: "vmplain", Name: "plain", Image: "alpine", Runtime: "runc", State: domain.VMStateStopped, RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff, CreatedAt: now},
	} {
		if err := store.Create(ctx, vm); err != nil {
			t.Fatal(err)
		}
	}
	svc := app.NewVMService(store, nil, &cni.NoopNetwork{}, app.WithDeviceStore(store))
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	nexusmcp.RegisterTools(s, svc, nil)

	out, failed := callTool(t, s, "vm_get", map[string]any{"id": "gpu"})
	if failed || !strings.Contains(out, `"hardware":{"device_classes":["gpu"]}`) || strings.Contains(out, "/dev/") {
		t.Fatalf("vm_get: %s", out)
	}
	out, _ = callTool(t, s, "vm_get", map[string]any{"id": "plain"})
	if strings.Contains(out, `"hardware"`) {
		t.Fatalf("plain vm_get: %s", out)
	}
	out, _ = callTool(t, s, "vm_list", map[string]any{"hardware": true})
	if !strings.Contains(out, "vmgpu") || strings.Contains(out, "vmplain") {
		t.Fatalf("vm_list hardware: %s", out)
	}
}
