// SPDX-License-Identifier: Apache-2.0
package inventory

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func touchFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHostProbeDevicesAndCapabilities(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	devRoot := filepath.Join(root, "dev")
	sysRoot := filepath.Join(root, "sys")
	procMod := filepath.Join(root, "proc", "modules")

	// GPU
	touchFile(t, filepath.Join(devRoot, "kfd"), "")
	touchFile(t, filepath.Join(devRoot, "dri", "renderD129"), "")
	touchFile(t, filepath.Join(devRoot, "dri", "renderD128"), "")

	// NPU
	touchFile(t, filepath.Join(devRoot, "accel", "accel0"), "")

	// RDMA + sysfs PCI address and node GUID
	touchFile(t, filepath.Join(devRoot, "infiniband", "rdma_cm"), "")
	touchFile(t, filepath.Join(devRoot, "infiniband", "uverbs0"), "")
	pciTarget := filepath.Join(sysRoot, "devices", "pci0000:00", "0000:c6:00.5")
	if err := os.MkdirAll(pciTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	verbsDir := filepath.Join(sysRoot, "class", "infiniband_verbs", "uverbs0")
	if err := os.MkdirAll(verbsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pciTarget, filepath.Join(verbsDir, "device")); err != nil {
		t.Fatal(err)
	}
	touchFile(t, filepath.Join(verbsDir, "ibdev"), "usb4_rdma0\n")
	touchFile(t, filepath.Join(sysRoot, "class", "infiniband", "usb4_rdma0", "node_guid"), "aaaa:bbbb:cccc:dddd\n")

	// Capabilities via sysfs module and /proc/modules
	if err := os.MkdirAll(filepath.Join(sysRoot, "module", "vcan"), 0o755); err != nil {
		t.Fatal(err)
	}
	touchFile(t, procMod, "amdxdna 12345 0 - Live 0x00000000\n")

	probe := &HostProbe{DevRoot: devRoot, SysRoot: sysRoot, ProcModules: procMod}
	inv, err := probe.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	gpus := inv.Devices[domain.DeviceClassGPU]
	if len(gpus) != 3 || gpus[0].Path != filepath.Join(devRoot, "kfd") || gpus[1].Path != filepath.Join(devRoot, "dri", "renderD128") {
		t.Fatalf("unexpected gpu devices: %+v", gpus)
	}
	npus := inv.Devices[domain.DeviceClassNPU]
	if len(npus) != 1 || npus[0].Path != filepath.Join(devRoot, "accel", "accel0") {
		t.Fatalf("unexpected npu devices: %+v", npus)
	}
	rdma := inv.Devices[domain.DeviceClassRDMA]
	if len(rdma) != 2 || rdma[1].IBDev != "usb4_rdma0" || rdma[1].PCIAddr != "0000:c6:00.5" || rdma[1].NodeGUID != "aaaa:bbbb:cccc:dddd" {
		t.Fatalf("unexpected rdma devices: %+v", rdma)
	}
	resolved, err := inv.ResolveRDMADevice(domain.RDMADeviceSelector{PCIAddr: "0000:c6:00.5"})
	if err != nil || resolved.Path != rdma[1].Path || resolved.IBDev != "usb4_rdma0" {
		t.Fatalf("ResolveRDMADevice = %+v, %v", resolved, err)
	}
	if !inv.HasCapability("vcan") || !inv.HasCapability("amdxdna") || inv.HasCapability("nonexistent") {
		t.Fatalf("unexpected capabilities: %+v", inv.Capabilities)
	}
}

func TestHostProbeEmptyHost(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	probe := &HostProbe{
		DevRoot:     filepath.Join(root, "dev"),
		SysRoot:     filepath.Join(root, "sys"),
		ProcModules: filepath.Join(root, "proc", "modules"),
	}
	inv, err := probe.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe empty host: %v", err)
	}
	if inv.HasDeviceClass(domain.DeviceClassGPU) || inv.HasDeviceClass(domain.DeviceClassNPU) || inv.HasDeviceClass(domain.DeviceClassRDMA) {
		t.Fatalf("expected empty device inventory, got %+v", inv.Devices)
	}
	if len(inv.Capabilities) != 0 {
		t.Fatalf("expected empty capabilities, got %+v", inv.Capabilities)
	}
	if len(inv.Labels) != 0 {
		t.Fatalf("expected empty labels, got %+v", inv.Labels)
	}
}

func TestHostProbeHybridIntelAndNvidiaCDI(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	devRoot := filepath.Join(root, "dev")
	sysRoot := filepath.Join(root, "sys")
	cdiDir := filepath.Join(root, "etc", "cdi")

	touchFile(t, filepath.Join(devRoot, "dri", "renderD128"), "")
	touchFile(t, filepath.Join(devRoot, "nvidiactl"), "")
	touchFile(t, filepath.Join(devRoot, "nvidia0"), "")
	touchFile(t, filepath.Join(sysRoot, "class", "drm", "card0", "device", "vendor"), "0x8086\n")
	touchFile(t, filepath.Join(sysRoot, "class", "drm", "card1", "device", "vendor"), "0x10de\n")
	touchFile(t, filepath.Join(cdiDir, "nvidia.yaml"), `
cdiVersion: 0.6.0
kind: nvidia.com/gpu
devices:
  - name: "0"
  - name: all
`)

	probe := &HostProbe{
		DevRoot:     devRoot,
		SysRoot:     sysRoot,
		ProcModules: filepath.Join(root, "proc", "modules"),
		CDIDirs:     []string{cdiDir},
	}
	inv, err := probe.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	if inv.Labels["gpu"] != "true" || inv.Labels["gpu.vendor"] != "nvidia" {
		t.Errorf("unexpected gpu/vendor labels: %+v", inv.Labels)
	}
	if inv.Labels["gpu.nvidia"] != "true" || inv.Labels["gpu.cuda"] != "true" || inv.Labels["gpu.nvenc"] != "true" || inv.Labels["gpu.intel"] != "true" {
		t.Errorf("missing hybrid nvidia/intel labels: %+v", inv.Labels)
	}
	if inv.Labels["cdi"] != "true" || inv.Labels["gpu.cdi"] != "true" {
		t.Errorf("missing cdi labels: %+v", inv.Labels)
	}
	if !inv.HasCapability("cdi:nvidia.com/gpu") || !inv.HasCapability("cuda") || !inv.HasCapability("nvenc") {
		t.Errorf("missing nvidia/cdi capabilities: %+v", inv.Capabilities)
	}
	if !inv.HasCapability("gpu.nvidia") || !inv.HasCapability("gpu.intel") || inv.HasCapability("gpu.amd") {
		t.Errorf("vendor capabilities should mirror vendor labels: %+v", inv.Capabilities)
	}

	var gpuPaths []string
	for _, d := range inv.Devices[domain.DeviceClassGPU] {
		gpuPaths = append(gpuPaths, d.Path)
	}
	if !slices.Contains(gpuPaths, "nvidia.com/gpu=all") {
		t.Errorf("expected nvidia.com/gpu=all in %v", gpuPaths)
	}
	if slices.Contains(gpuPaths, "nvidia.com/gpu=0") || slices.Contains(gpuPaths, filepath.Join(devRoot, "nvidia0")) {
		t.Errorf("when CDI =all is present, duplicate nvidia entries should be omitted: %v", gpuPaths)
	}
}

func TestHostProbeRawNvidiaWithoutCDI(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	devRoot := filepath.Join(root, "dev")
	touchFile(t, filepath.Join(devRoot, "nvidiactl"), "")
	touchFile(t, filepath.Join(devRoot, "nvidia-uvm"), "")
	touchFile(t, filepath.Join(devRoot, "nvidia0"), "")
	if err := os.MkdirAll(filepath.Join(devRoot, "nvidia-caps"), 0o755); err != nil {
		t.Fatal(err)
	}

	probe := &HostProbe{
		DevRoot:     devRoot,
		SysRoot:     filepath.Join(root, "sys"),
		ProcModules: filepath.Join(root, "proc", "modules"),
		CDIDirs:     []string{},
	}
	inv, err := probe.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	var gpuPaths []string
	for _, d := range inv.Devices[domain.DeviceClassGPU] {
		gpuPaths = append(gpuPaths, d.Path)
	}
	if len(gpuPaths) != 3 {
		t.Fatalf("expected 3 raw nvidia devices (ignoring nvidia-caps dir), got %v", gpuPaths)
	}
	if inv.Labels["gpu.vendor"] != "nvidia" || inv.Labels["cdi"] != "" {
		t.Errorf("unexpected labels: %+v", inv.Labels)
	}
}

func TestHostProbeAMDKFDLabels(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	devRoot := filepath.Join(root, "dev")
	sysRoot := filepath.Join(root, "sys")
	touchFile(t, filepath.Join(devRoot, "kfd"), "")
	touchFile(t, filepath.Join(sysRoot, "class", "drm", "card0", "device", "vendor"), "0x1002\n")

	probe := &HostProbe{
		DevRoot:     devRoot,
		SysRoot:     sysRoot,
		ProcModules: filepath.Join(root, "proc", "modules"),
		CDIDirs:     []string{},
	}
	inv, err := probe.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if inv.Labels["gpu"] != "true" || inv.Labels["gpu.vendor"] != "amd" || inv.Labels["gpu.amd"] != "true" || inv.Labels["gpu.rocm"] != "true" {
		t.Errorf("unexpected AMD labels: %+v", inv.Labels)
	}
	if !inv.HasCapability("gpu.amd") || inv.HasCapability("gpu.nvidia") || inv.HasCapability("gpu.intel") {
		t.Errorf("vendor capabilities should mirror vendor labels: %+v", inv.Capabilities)
	}
}
