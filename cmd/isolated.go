// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// isolatedOps builds the offline isolated host backend used by startup reconciliation
// (teardown with independent verification and orphan cleanup). It never advertises an
// isolated capability; uploads fail closed until an output sink is bound.
func isolatedOps(rt *ctrd.Runtime, stateDir string) isolatedkata.Ops {
	cd := isolatedkata.Containerd{Client: rt.Client(), NS: rt.Namespace(), Snap: rt.Snapshotter()}
	cfg := isolatedkata.Config{
		NetNS:       isolatedkata.VsockNetNS{Roots: vsockproof.Roots{NetNS: isolatedkata.DefaultNetNSRoot}},
		Runtime:     cd,
		ScratchRoot: filepath.Join(stateDir, "isolated-scratch"),
		StagedRoot:  filepath.Join(stateDir, "isolated-staged"),
		// Durable child netns state, outside the scratch root.
		NetNSStateRoot: filepath.Join(stateDir, "isolated-netns-state"),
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
	l, _ := isolatedkata.New(cfg) // errors only on missing netns, runtime or roots, all set above
	return isolatedkata.Ops{L: l, Verifier: isolatedteardown.Verifier{
		CD:        isolatedteardown.Containerd{Client: rt.Client(), Namespace: rt.Namespace()},
		Listeners: isolatedkata.Listeners{L: l},
		Sysctls:   isolatedteardown.HostSysctls{ProcRoot: "/proc"},
	}}
}

// isolatedHostCheck is the live host check of the isolated runtime used by the trusted fixture
// harness: Kata configured with QEMU only, the pinned host-owned gate present next to the daemon,
// and the vsock namespace preflight passing.
func isolatedHostCheck() func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, settings, err := ctrd.KataConfig(ctx, isolatedkata.RuntimeHandler)
		if err != nil {
			return "", fmt.Errorf("kata configuration: %w", err)
		}
		hv, ok := settings["hypervisor"].(map[string]any)
		if _, qemu := hv["qemu"]; !ok || len(hv) != 1 || !qemu {
			return "", errors.New("kata must be configured with the qemu hypervisor only")
		}
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		if fi, err := os.Stat(filepath.Join(filepath.Dir(exe), "nexus-isolated-gate")); err != nil || !fi.Mode().IsRegular() {
			return "", errors.New("nexus-isolated-gate is not installed next to the daemon")
		}
		if err := vsockproof.Preflight("/proc"); err != nil {
			return "", fmt.Errorf("vsock preflight: %w", err)
		}
		return "qemu", nil
	}
}
