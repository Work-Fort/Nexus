// SPDX-License-Identifier: Apache-2.0
package rdma

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const defaultBWProbeDuration = 2 * time.Second

// CmdRunner abstracts external CLI calls (`ibv_devinfo`, `ib_write_bw`) for deterministic tests.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type osCmdRunner struct{}

func (osCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Monitor implements domain.RDMAMonitor with router safety and no module reload side effects.
type Monitor struct {
	Cmd              CmdRunner
	Inventory        domain.InventoryProvider
	RouterAlive      func(ctx context.Context) bool
	DriverDebugfsDir string
	BWDuration       time.Duration
	Now              func() time.Time
}

var _ domain.RDMAMonitor = (*Monitor)(nil)

func (m *Monitor) cmd() CmdRunner {
	if m.Cmd != nil {
		return m.Cmd
	}
	return osCmdRunner{}
}

func (m *Monitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now().UTC()
}

func (m *Monitor) bwDuration() time.Duration {
	if m.BWDuration > 0 {
		return m.BWDuration
	}
	return defaultBWProbeDuration
}

// ProbePorts runs `ibv_devinfo` and enriches results with stable host inventory metadata.
func (m *Monitor) ProbePorts(ctx context.Context) ([]domain.RDMAPortInfo, error) {
	out, err := m.cmd().Run(ctx, "ibv_devinfo")
	if err != nil {
		return nil, fmt.Errorf("ibv_devinfo: %w: %s", err, strings.TrimSpace(string(out)))
	}
	ports := ParseIBVDevinfo(string(out))

	if m.Inventory != nil {
		if inv, ierr := m.Inventory.Probe(ctx); ierr == nil {
			for i := range ports {
				if dev, err := inv.ResolveRDMADevice(domain.RDMADeviceSelector{
					NodeGUID: ports[i].NodeGUID,
					IBDev:    ports[i].IBDev,
				}); err == nil {
					ports[i].PCIAddr = dev.PCIAddr
					ports[i].UverbsPath = dev.Path
					if ports[i].NodeGUID == "" {
						ports[i].NodeGUID = dev.NodeGUID
					}
				}
			}
		}
	}
	return ports, nil
}

// ProbeBandwidth runs a short `ib_write_bw` probe targeting peerAddr and returns Gb/s.
func (m *Monitor) ProbeBandwidth(ctx context.Context, ibdev, peerAddr string, duration time.Duration) (float64, error) {
	if strings.TrimSpace(peerAddr) == "" {
		return 0, fmt.Errorf("peer address is required for ib_write_bw: %w", domain.ErrValidation)
	}
	if duration <= 0 {
		duration = m.bwDuration()
	}
	sec := max(int(duration.Round(time.Second).Seconds()), 1)
	args := []string{"-D", strconv.Itoa(sec), "--report_gbits"}
	if strings.TrimSpace(ibdev) != "" {
		args = append(args, "-d", ibdev)
	}
	args = append(args, peerAddr)

	out, err := m.cmd().Run(ctx, "ib_write_bw", args...)
	if err != nil {
		return 0, fmt.Errorf("ib_write_bw: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return ParseIBWriteBW(string(out))
}

// CheckLink verifies router safety, resolves the target RDMA HCA stably, inspects port state and
// safe driver debugfs state, and optionally runs a short `ib_write_bw` probe.
func (m *Monitor) CheckLink(ctx context.Context, sel domain.RDMADeviceSelector, peerAddr string, runBW bool) (domain.RDMALinkHealth, error) {
	routerAlive := true
	if m.RouterAlive != nil {
		routerAlive = m.RouterAlive(ctx)
	}

	health := domain.RDMALinkHealth{
		IBDev:       sel.IBDev,
		PCIAddr:     sel.PCIAddr,
		NodeGUID:    sel.NodeGUID,
		RouterAlive: routerAlive,
	}

	if !routerAlive {
		// Safety invariant: never touch /sys/kernel/debug/thunderbolt/* or any debugfs
		// entry on an unresponsive router.
		health.DebugfsSkipped = true
		health.State = domain.RDMALinkDown
		health.Detail = "router unresponsive; debugfs read skipped"
		return health, nil
	}

	if m.Inventory != nil {
		inv, err := m.Inventory.Probe(ctx)
		if err != nil {
			return health, fmt.Errorf("probe inventory: %w", err)
		}
		if dev, err := inv.ResolveRDMADevice(sel); err == nil {
			health.IBDev = dev.IBDev
			health.PCIAddr = dev.PCIAddr
			health.NodeGUID = dev.NodeGUID
		} else {
			health.Detail = err.Error()
			health.State = domain.RDMALinkDown
			return health, err
		}
	}

	ports, err := m.ProbePorts(ctx)
	if err != nil {
		health.State = domain.RDMALinkUnknown
		health.Detail = err.Error()
		return health, err
	}

	var matched *domain.RDMAPortInfo
	for i := range ports {
		if health.IBDev != "" && ports[i].IBDev == health.IBDev {
			matched = &ports[i]
			break
		}
		if health.NodeGUID != "" && strings.EqualFold(ports[i].NodeGUID, health.NodeGUID) {
			matched = &ports[i]
			break
		}
	}
	if matched != nil {
		health.IBDev = matched.IBDev
		health.PortState = matched.State
		if health.NodeGUID == "" {
			health.NodeGUID = matched.NodeGUID
		}
	}

	if summary, skipped := m.readDriverDebugfs(health.IBDev, routerAlive); skipped {
		health.DebugfsSkipped = true
	} else if summary != "" {
		health.DebugfsSummary = summary
	}

	if runBW && health.PortState == "PORT_ACTIVE" && strings.TrimSpace(peerAddr) != "" {
		gbps, berr := m.ProbeBandwidth(ctx, health.IBDev, peerAddr, m.bwDuration())
		if berr != nil {
			health.State = domain.RDMALinkDegraded
			health.Detail = berr.Error()
			return health, nil
		}
		health.MeasuredGbps = &gbps
		health.MeasuredAt = m.now()
	}

	health.State = domain.RDMAClassify(health.PortState, health.MeasuredGbps, routerAlive)
	return health, nil
}

func (m *Monitor) readDriverDebugfs(ibdev string, routerAlive bool) (summary string, skipped bool) {
	if m.DriverDebugfsDir == "" {
		return "", false
	}
	clean := filepath.Clean(m.DriverDebugfsDir)
	// Reject /sys/kernel/debug/thunderbolt paths unconditionally unless router is proven alive,
	// and never traverse into thunderbolt debugfs when routerAlive is false.
	if !routerAlive || clean == "/sys/kernel/debug/thunderbolt" || strings.HasPrefix(clean, "/sys/kernel/debug/thunderbolt/") {
		return "", true
	}
	entries, err := os.ReadDir(clean)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if ibdev != "" && !strings.Contains(name, ibdev) && name != "status" && name != "state" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(clean, name))
		if err != nil {
			continue
		}
		text := strings.TrimSpace(string(b))
		if text != "" {
			return name + ": " + text, false
		}
	}
	return "", false
}
