// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// noIsolatedListeners: offline isolated sandboxes (channel mode NONE) never get a host
// listener or grant, so there is nothing to count.
type noIsolatedListeners struct{}

func (noIsolatedListeners) OpenListeners(context.Context, string) (int, error) { return 0, nil }

// isolatedOps builds the offline isolated host backend used by startup reconciliation
// (teardown with independent verification and orphan cleanup). It never advertises an
// isolated capability; uploads fail closed until an output sink is bound.
func isolatedOps(rt *ctrd.Runtime, stateDir string) isolatedkata.Ops {
	cd := isolatedkata.Containerd{Client: rt.Client(), NS: rt.Namespace(), Snap: rt.Snapshotter()}
	cfg := isolatedkata.Config{
		NetNS:       isolatedkata.VsockNetNS{Roots: vsockproof.Roots{NetNS: isolatedkata.DefaultNetNSRoot}},
		Runtime:     cd,
		ScratchRoot: filepath.Join(stateDir, "isolated-scratch"),
	}
	if exe, err := os.Executable(); err == nil {
		cfg.GateHostPath = filepath.Join(filepath.Dir(exe), "nexus-isolated-gate")
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		cfg.HostKernel = strings.TrimSpace(string(b))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, settings, err := ctrd.KataConfig(ctx, isolatedkata.RuntimeHandler); err == nil {
		if hv, ok := settings["hypervisor"].(map[string]any); ok && len(hv) == 1 {
			if _, qemu := hv["qemu"]; qemu {
				cfg.ConfiguredVMM = "qemu"
			}
		}
	}
	l, _ := isolatedkata.New(cfg) // errors only on missing netns, runtime or scratch root, all set above
	return isolatedkata.Ops{L: l, Verifier: isolatedteardown.Verifier{
		CD:        isolatedteardown.Containerd{Client: rt.Client(), Namespace: rt.Namespace()},
		Listeners: noIsolatedListeners{},
		Sysctls:   isolatedteardown.HostSysctls{ProcRoot: "/proc"},
	}}
}
