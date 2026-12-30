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
	return isolatedOpsWith(rt, stateDir, func(*isolatedkata.Config) {})
}

const (
	// kataShimExe is the executable the wrapped handler execs once it joined the child netns; a
	// live shim running anything else fails verification.
	kataShimExe = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
	// kataSharedDir holds each sandbox's virtiofs share: rw on the host, bound read-only to ro in
	// the shim's own mount namespace.
	kataSharedDir = "/run/kata-containers/shared/sandboxes"
)

// isolatedBackend builds the executing isolated host backend. The scheduler calls it only when the
// trusted fixture harness is enabled; bind serves the KATA_INFERENCE channel. Outputs are kept on
// this node under the state directory.
func isolatedBackend(rt *ctrd.Runtime, stateDir string) func(isolatedkata.BindInferenceFunc) isolatedkata.Ops {
	return func(bind isolatedkata.BindInferenceFunc) isolatedkata.Ops {
		ops := isolatedOpsWith(rt, stateDir, func(cfg *isolatedkata.Config) {
			cfg.BindInference = bind
			cfg.ShimExe = kataShimExe
			cfg.VirtiofsExports = kataVirtiofsExports
		})
		ops.Sink = isolatedkata.FileSink{Root: filepath.Join(stateDir, "isolated-outputs")}
		return ops
	}
}

// kataVirtiofsExports is the one read-only split export of a sandbox (its id is the container's).
func kataVirtiofsExports(containerID string) []string {
	base := filepath.Join(kataSharedDir, containerID)
	return []string{base + "/ro=" + base + "/rw:ro"}
}

func isolatedOpsWith(rt *ctrd.Runtime, stateDir string, extra func(*isolatedkata.Config)) isolatedkata.Ops {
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
	extra(&cfg)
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
