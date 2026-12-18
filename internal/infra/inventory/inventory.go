// SPDX-License-Identifier: Apache-2.0

// Package inventory probes host device classes (gpu, npu, rdma) and kernel
// capabilities without touching debugfs or unloading modules.
package inventory

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cdi"
)

// HostProbe implements domain.InventoryProvider against /dev, /sys, /proc, and CDI spec dirs.
type HostProbe struct {
	DevRoot     string
	SysRoot     string
	ProcModules string
	CDIDirs     []string
}

var _ domain.InventoryProvider = (*HostProbe)(nil)

// NewHostProbe returns a HostProbe targeting the standard host paths.
func NewHostProbe() *HostProbe {
	return &HostProbe{
		DevRoot:     "/dev",
		SysRoot:     "/sys",
		ProcModules: "/proc/modules",
		CDIDirs:     append([]string(nil), cdi.DefaultDirs...),
	}
}

func (p *HostProbe) devRoot() string {
	if p.DevRoot != "" {
		return p.DevRoot
	}
	return "/dev"
}

func (p *HostProbe) sysRoot() string {
	if p.SysRoot != "" {
		return p.SysRoot
	}
	return "/sys"
}

func (p *HostProbe) procModules() string {
	if p.ProcModules != "" {
		return p.ProcModules
	}
	return "/proc/modules"
}

func (p *HostProbe) cdiDirs() []string {
	if p.CDIDirs != nil {
		return p.CDIDirs
	}
	if p.DevRoot == "" && p.SysRoot == "" && p.ProcModules == "" {
		return cdi.DefaultDirs
	}
	return nil
}

// Probe discovers available GPU, NPU, and RDMA device nodes, CDI specs, kernel module capabilities, and derived labels.
func (p *HostProbe) Probe(_ context.Context) (domain.HostInventory, error) {
	inv := domain.HostInventory{
		Devices:      map[domain.DeviceClass][]domain.HostDevice{},
		Capabilities: map[string]bool{},
	}

	var cdiDevs []cdi.DiscoveredDevice
	if dirs := p.cdiDirs(); len(dirs) > 0 {
		if discovered, err := cdi.Discover(dirs); err == nil && len(discovered) > 0 {
			cdiDevs = discovered
			inv.CDIDevices = make([]string, 0, len(discovered))
			for _, d := range discovered {
				inv.CDIDevices = append(inv.CDIDevices, d.QualifiedName)
			}
		}
	}

	nvidiaPaths := p.probeRawNvidiaDevices()
	if gpus := p.probeGPU(cdiDevs, nvidiaPaths); len(gpus) > 0 {
		inv.Devices[domain.DeviceClassGPU] = gpus
	}
	if npus := p.probeNPU(); len(npus) > 0 {
		inv.Devices[domain.DeviceClassNPU] = npus
	}
	if rdma := p.probeRDMA(); len(rdma) > 0 {
		inv.Devices[domain.DeviceClassRDMA] = rdma
	}

	p.probeCapabilities(inv.Capabilities, cdiDevs, nvidiaPaths)
	if lbls := p.probeLabels(inv, cdiDevs, nvidiaPaths); len(lbls) > 0 {
		inv.Labels = lbls
	}
	// GPU vendors are also capabilities, so a job or build profile can select a vendor
	// (gpu.amd, gpu.intel, gpu.nvidia) the same way it requires a kernel module.
	for _, k := range []string{"gpu.amd", "gpu.intel", "gpu.nvidia"} {
		if inv.Labels[k] == "true" {
			inv.Capabilities[k] = true
		}
	}
	return inv, nil
}

func (p *HostProbe) probeRawNvidiaDevices() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(path string) {
		if !fileExists(path) || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for _, base := range []string{"nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset"} {
		add(filepath.Join(p.devRoot(), base))
	}
	cards, _ := filepath.Glob(filepath.Join(p.devRoot(), "nvidia[0-9]*"))
	sort.Strings(cards)
	for _, c := range cards {
		base := filepath.Base(c)
		suffix := strings.TrimPrefix(base, "nvidia")
		if suffix == "" || !allDigits(suffix) {
			continue
		}
		add(c)
	}
	return out
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func (p *HostProbe) probeGPU(cdiDevs []cdi.DiscoveredDevice, nvidiaPaths []string) []domain.HostDevice {
	var devs []domain.HostDevice
	kfd := filepath.Join(p.devRoot(), "kfd")
	if fileExists(kfd) {
		devs = append(devs, domain.HostDevice{
			Path:   kfd,
			Class:  domain.DeviceClassGPU,
			Shared: true,
		})
	}
	renders, _ := filepath.Glob(filepath.Join(p.devRoot(), "dri", "renderD*"))
	sort.Strings(renders)
	for _, r := range renders {
		if fileExists(r) {
			devs = append(devs, domain.HostDevice{
				Path:   r,
				Class:  domain.DeviceClassGPU,
				Shared: true,
			})
		}
	}

	hasNvidiaCDI := false
	byKind := make(map[string][]cdi.DiscoveredDevice)
	var kinds []string
	for _, d := range cdiDevs {
		if d.Class != "gpu" {
			continue
		}
		if d.Vendor == "nvidia.com" {
			hasNvidiaCDI = true
		}
		if _, exists := byKind[d.Kind]; !exists {
			kinds = append(kinds, d.Kind)
		}
		byKind[d.Kind] = append(byKind[d.Kind], d)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		items := byKind[kind]
		allName := ""
		for _, it := range items {
			if it.Name == "all" {
				allName = it.QualifiedName
				break
			}
		}
		if allName != "" {
			devs = append(devs, domain.HostDevice{
				Path:   allName,
				Class:  domain.DeviceClassGPU,
				Shared: true,
			})
			continue
		}
		for _, it := range items {
			devs = append(devs, domain.HostDevice{
				Path:   it.QualifiedName,
				Class:  domain.DeviceClassGPU,
				Shared: true,
			})
		}
	}

	if !hasNvidiaCDI {
		for _, np := range nvidiaPaths {
			devs = append(devs, domain.HostDevice{
				Path:   np,
				Class:  domain.DeviceClassGPU,
				Shared: true,
			})
		}
	}
	return devs
}

func (p *HostProbe) probeNPU() []domain.HostDevice {
	accels, _ := filepath.Glob(filepath.Join(p.devRoot(), "accel", "accel*"))
	sort.Strings(accels)
	var devs []domain.HostDevice
	for _, a := range accels {
		if fileExists(a) {
			devs = append(devs, domain.HostDevice{
				Path:   a,
				Class:  domain.DeviceClassNPU,
				Shared: true,
			})
		}
	}
	return devs
}

func (p *HostProbe) probeRDMA() []domain.HostDevice {
	var devs []domain.HostDevice
	cm := filepath.Join(p.devRoot(), "infiniband", "rdma_cm")
	if fileExists(cm) {
		devs = append(devs, domain.HostDevice{
			Path:   cm,
			Class:  domain.DeviceClassRDMA,
			Shared: true,
		})
	}
	uverbs, _ := filepath.Glob(filepath.Join(p.devRoot(), "infiniband", "uverbs*"))
	sort.Strings(uverbs)
	for _, uv := range uverbs {
		if !fileExists(uv) {
			continue
		}
		name := filepath.Base(uv)
		ibdev, pci, guid := p.rdmaIdentity(name)
		devs = append(devs, domain.HostDevice{
			Path:     uv,
			Class:    domain.DeviceClassRDMA,
			Shared:   true,
			IBDev:    ibdev,
			PCIAddr:  pci,
			NodeGUID: guid,
		})
	}
	return devs
}

func (p *HostProbe) rdmaIdentity(uverbsName string) (ibdev, pciAddr, nodeGUID string) {
	verbsDir := filepath.Join(p.sysRoot(), "class", "infiniband_verbs", uverbsName)
	if target, err := os.Readlink(filepath.Join(verbsDir, "device")); err == nil {
		pciAddr = filepath.Base(target)
	}
	if ibdevBytes, err := os.ReadFile(filepath.Join(verbsDir, "ibdev")); err == nil {
		ibdev = strings.TrimSpace(string(ibdevBytes))
		if ibdev != "" {
			if guidBytes, err := os.ReadFile(filepath.Join(p.sysRoot(), "class", "infiniband", ibdev, "node_guid")); err == nil {
				nodeGUID = strings.TrimSpace(string(guidBytes))
			}
		}
	}
	return ibdev, pciAddr, nodeGUID
}

func (p *HostProbe) probeCapabilities(caps map[string]bool, cdiDevs []cdi.DiscoveredDevice, nvidiaPaths []string) {
	if entries, err := os.ReadDir(filepath.Join(p.sysRoot(), "module")); err == nil {
		for _, e := range entries {
			if e.Name() != "" {
				caps[e.Name()] = true
			}
		}
	}
	if raw, err := os.ReadFile(p.procModules()); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				caps[fields[0]] = true
			}
		}
	}
	hasNvidiaCDI := false
	if len(cdiDevs) > 0 {
		caps["cdi"] = true
		for _, d := range cdiDevs {
			caps["cdi:"+d.Kind] = true
			if d.Class == "gpu" {
				caps["gpu.cdi"] = true
				if d.Vendor == "nvidia.com" {
					hasNvidiaCDI = true
				}
			}
		}
	}
	if hasNvidiaCDI || len(nvidiaPaths) > 0 || caps["nvidia"] {
		caps["gpu.nvidia"] = true
		caps["cuda"] = true
		caps["nvenc"] = true
	}
}

func (p *HostProbe) probeLabels(inv domain.HostInventory, cdiDevs []cdi.DiscoveredDevice, nvidiaPaths []string) map[string]string {
	var hasNvidia, hasAMD, hasIntel, hasGPUCDI bool
	hasKFD := fileExists(filepath.Join(p.devRoot(), "kfd"))
	if hasKFD {
		hasAMD = true
	}
	if len(nvidiaPaths) > 0 || inv.Capabilities["nvidia"] {
		hasNvidia = true
	}
	for _, d := range cdiDevs {
		if d.Class != "gpu" {
			continue
		}
		hasGPUCDI = true
		switch d.Vendor {
		case "nvidia.com":
			hasNvidia = true
		case "amd.com":
			hasAMD = true
		case "intel.com":
			hasIntel = true
		}
	}

	drmVendors, _ := filepath.Glob(filepath.Join(p.sysRoot(), "class", "drm", "card*", "device", "vendor"))
	for _, vf := range drmVendors {
		raw, err := os.ReadFile(vf)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(string(raw))) {
		case "0x10de":
			hasNvidia = true
		case "0x1002":
			hasAMD = true
		case "0x8086":
			hasIntel = true
		}
	}

	lbls := make(map[string]string)
	if len(cdiDevs) > 0 {
		lbls["cdi"] = "true"
		if hasGPUCDI {
			lbls["gpu.cdi"] = "true"
		}
	}
	hasGPU := len(inv.Devices[domain.DeviceClassGPU]) > 0 || hasNvidia || hasAMD || hasIntel
	if hasGPU {
		lbls["gpu"] = "true"
		if hasNvidia {
			lbls["gpu.nvidia"] = "true"
			lbls["gpu.cuda"] = "true"
			lbls["gpu.nvenc"] = "true"
		}
		if hasAMD {
			lbls["gpu.amd"] = "true"
			if hasKFD {
				lbls["gpu.rocm"] = "true"
			}
		}
		if hasIntel {
			lbls["gpu.intel"] = "true"
		}
		switch {
		case hasNvidia:
			lbls["gpu.vendor"] = "nvidia"
		case hasAMD:
			lbls["gpu.vendor"] = "amd"
		case hasIntel:
			lbls["gpu.vendor"] = "intel"
		}
	}
	if len(lbls) == 0 {
		return nil
	}
	return lbls
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
