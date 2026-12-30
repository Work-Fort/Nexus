// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/internal/config"
	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/kataconf"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// isolatedOps builds the offline isolated host backend used by startup reconciliation
// (teardown with independent verification and orphan cleanup). It never advertises an
// isolated capability; uploads fail closed until an output sink is bound.
func isolatedOps(rt *ctrd.Runtime, stateDir string, priv isolatedPrivilege) isolatedkata.Ops {
	return isolatedOpsWith(rt, stateDir, priv, func(*isolatedkata.Config) {})
}

// isolatedPrivilege is how the isolated backend does its few privileged steps. Root does them
// in process; any other user through the two setcap helpers, and the daemon itself never needs
// a capability.
type isolatedPrivilege struct {
	netnsRoot string
	netns     *isolatedkata.HelperNetNS // nil: in process
	verify    isolatedkata.HelperVerifier
}

func newIsolatedPrivilege() isolatedPrivilege {
	return isolatedPrivilegeFor(os.Geteuid(), config.GetString("isolated-netns-root"),
		helperPath(config.GetString("isolated-netns-helper")), helperPath(config.GetString("isolated-verify-helper")),
		ownsDir)
}

func isolatedPrivilegeFor(uid int, root, netnsBin, verifyBin string, owns func(dir string, uid int) bool) isolatedPrivilege {
	if root == "" {
		root = vsockproof.IsolatedNetNSRoot
		// A personal install's own directory, so that it never meets a system daemon's.
		if uid != 0 && !owns(root, uid) {
			root = vsockproof.UserIsolatedNetNSRoot(uint32(uid))
		}
	}
	p := isolatedPrivilege{netnsRoot: root}
	if uid != 0 {
		p.netns = &isolatedkata.HelperNetNS{Bin: netnsBin, Root: root}
		p.verify = isolatedkata.HelperVerifier{Bin: verifyBin}
	}
	return p
}

func ownsDir(dir string, uid int) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// helperPath prefers the helper installed next to the daemon to one on PATH.
func helperPath(bin string) string {
	if strings.Contains(bin, "/") {
		return bin
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), bin)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return bin
}

// listen returns the listener transfer of the netns helper, nil when the daemon binds itself.
func (p isolatedPrivilege) listen() func(nsPath string, port uint32) (*os.File, error) {
	if p.netns == nil {
		return nil
	}
	return p.netns.Listen
}

// check reports whether the helpers this daemon needs can be used.
func (p isolatedPrivilege) check(ctx context.Context) error {
	if p.netns == nil {
		return nil
	}
	if _, err := exec.LookPath(p.verify.Bin); err != nil {
		return fmt.Errorf("isolated verify helper: %w", err)
	}
	return p.netns.Check(ctx)
}

// isolatedBackend builds the executing isolated host backend. The scheduler calls it only when the
// trusted fixture harness is enabled; bind serves the KATA_INFERENCE channel. Outputs are kept on
// this node under the state directory.
func isolatedBackend(rt *ctrd.Runtime, stateDir string, priv isolatedPrivilege) func(isolatedkata.BindInferenceFunc) isolatedkata.Ops {
	return func(bind isolatedkata.BindInferenceFunc) isolatedkata.Ops {
		ops := isolatedOpsWith(rt, stateDir, priv, func(cfg *isolatedkata.Config) {
			cfg.BindInference = bind
			cfg.ShimExe = isolatedproto.KataShimExe
			cfg.VirtiofsExports = isolatedproto.VirtiofsExports
		})
		ops.Sink = isolatedkata.FileSink{Root: filepath.Join(stateDir, "isolated-outputs")}
		return ops
	}
}

func isolatedOpsWith(rt *ctrd.Runtime, stateDir string, priv isolatedPrivilege, extra func(*isolatedkata.Config)) isolatedkata.Ops {
	cd := isolatedkata.Containerd{Client: rt.Client(), NS: rt.Namespace(), Snap: rt.Snapshotter(),
		KataConfigPath: kataconf.IsolatedPath}
	cfg := isolatedkata.Config{
		NetNS:       isolatedkata.VsockNetNS{Roots: vsockproof.Roots{NetNS: priv.netnsRoot}},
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
	if err := ctrd.IsolatedKataConfig(ctx, isolatedkata.RuntimeHandler, kataconf.IsolatedPath); err == nil {
		cfg.ConfiguredVMM = "qemu"
	}
	verifier := isolatedteardown.Verifier{
		CD:      isolatedteardown.Containerd{Client: rt.Client(), Namespace: rt.Namespace()},
		Sysctls: isolatedteardown.HostSysctls{ProcRoot: "/proc"},
	}
	if priv.netns != nil {
		cfg.NetNS, cfg.VerifyLive = priv.netns, priv.verify.VerifyLive
		verifier.Host = priv.verify.VerifyTeardown
	}
	extra(&cfg)
	l, _ := isolatedkata.New(cfg) // errors only on missing netns, runtime or roots, all set above
	verifier.Listeners = isolatedkata.Listeners{L: l}
	return isolatedkata.Ops{L: l, Verifier: verifier}
}

// isolatedHostCheck is the live host check of the isolated runtime used by the trusted fixture
// harness: the isolated shim installed, its explicit Kata configuration QEMU-only, the pinned host-owned gate present next to the daemon,
// the helpers usable (unless the daemon is root) and the vsock namespace preflight passing.
func isolatedHostCheck(priv isolatedPrivilege) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := ctrd.IsolatedKataConfig(ctx, isolatedkata.RuntimeHandler, kataconf.IsolatedPath); err != nil {
			return "", err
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
		if err := priv.check(ctx); err != nil {
			return "", err
		}
		return "qemu", nil
	}
}
