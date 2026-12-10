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
)

// HostProbe implements domain.InventoryProvider against /dev, /sys, and /proc.
type HostProbe struct {
	DevRoot     string
	SysRoot     string
	ProcModules string
}

var _ domain.InventoryProvider = (*HostProbe)(nil)

// NewHostProbe returns a HostProbe targeting the standard host paths.
func NewHostProbe() *HostProbe {
	return &HostProbe{
		DevRoot:     "/dev",
		SysRoot:     "/sys",
		ProcModules: "/proc/modules",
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

// Probe discovers available GPU, NPU, and RDMA device nodes and loaded kernel module capabilities.
func (p *HostProbe) Probe(_ context.Context) (domain.HostInventory, error) {
	inv := domain.HostInventory{
		Devices:      map[domain.DeviceClass][]domain.HostDevice{},
		Capabilities: map[string]bool{},
	}

	if gpus := p.probeGPU(); len(gpus) > 0 {
		inv.Devices[domain.DeviceClassGPU] = gpus
	}
	if npus := p.probeNPU(); len(npus) > 0 {
		inv.Devices[domain.DeviceClassNPU] = npus
	}
	if rdma := p.probeRDMA(); len(rdma) > 0 {
		inv.Devices[domain.DeviceClassRDMA] = rdma
	}

	p.probeCapabilities(inv.Capabilities)
	return inv, nil
}

func (p *HostProbe) probeGPU() []domain.HostDevice {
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

func (p *HostProbe) probeCapabilities(caps map[string]bool) {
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
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
