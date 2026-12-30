// SPDX-License-Identifier: Apache-2.0

package isolatedverify

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// Host is what VerifyLive and VerifyTeardown observe the host through.
type Host struct {
	ProcRoot string // /proc
	// HostVsock dumps the vsock sockets of the host root netns.
	HostVsock func() ([]vsockproof.VsockSocket, error)
	// SocketDomain reads the address family of a process's socket fd.
	SocketDomain func(pid, fd int) (int, error)
	// Gate is the pinned gate binary; it must belong to GateOwner (root).
	Gate      string
	GateOwner uint32
	// Output is the generation's output directory, opened by the caller (VerifyLive only).
	Output *os.File
}

// LiveHost observes the real host. The pinned gate is the one installed next to this program.
func LiveHost() Host {
	h := Host{ProcRoot: "/proc", SocketDomain: vsockproof.PidfdSocketDomain,
		HostVsock: func() ([]vsockproof.VsockSocket, error) { return vsockproof.DumpVsock(nil) }}
	if exe, err := os.Executable(); err == nil {
		h.Gate = filepath.Join(filepath.Dir(exe), vsockproof.GateName)
	}
	return h
}

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{isolatedproto.ErrRefused}, a...)...)
}

// VerifyLive verifies the running sandbox of one generation. The shim, its VMM and virtiofsd
// are found from the generation's container id; the request only states what they must be.
func (h Host) VerifyLive(r isolatedproto.LiveRequest) (Result, error) {
	if !isolatedproto.ValidSandboxGeneration(r.Generation) || !isolatedproto.ValidNamespace(r.Namespace) {
		return Result{}, refuse("generation %q, namespace %q", r.Generation, r.Namespace)
	}
	id := isolatedproto.ContainerID(r.Generation)
	if r.ExpectedShimExe != isolatedproto.KataShimExe {
		return Result{}, refuse("shim executable %q", r.ExpectedShimExe)
	}
	exports := isolatedproto.VirtiofsExports(id)
	if !slices.Equal(r.ExpectedExports, exports) {
		return Result{}, refuse("exports %q are not this sandbox's", r.ExpectedExports)
	}
	if r.ExpectedNSInode == 0 {
		return Result{}, refuse("no child netns inode")
	}
	e := Expect{
		ProcRoot: h.ProcRoot, ChildNetNS: "net:[" + strconv.FormatUint(r.ExpectedNSInode, 10) + "]",
		ConfiguredVMM: r.ConfiguredVMM, RequiredVMM: vmmQEMU, VirtiofsExports: exports,
		GuestReport: r.GuestReport, HostKernel: r.HostKernel, ChannelMode: channelNone,
		HostListeners: r.ChildVsock, ChildVsockInodes: vsockproof.InodeSet(r.ChildVsock),
	}
	switch r.ExpectedProfile {
	case isolatedproto.ProfileOffline:
		if r.ExpectedInferencePort != 0 || r.ExpectedListenerInode != 0 {
			return Result{}, refuse("an offline sandbox has no listener")
		}
	case isolatedproto.ProfileInference:
		if err := vsockproof.ValidateListenerPort(r.ExpectedInferencePort); err != nil {
			return Result{}, refuse("%w", err)
		}
		if r.ExpectedListenerInode == 0 {
			return Result{}, refuse("no listener inode")
		}
		s, err := vsockproof.SnapshotHost(h.ProcRoot)
		if err != nil {
			return Result{}, fmt.Errorf("host vsock sysctls: %w", err)
		}
		g2h, err := strconv.Atoi(s.G2HFallback)
		if err != nil {
			return Result{}, fmt.Errorf("host g2h_fallback: %w", err)
		}
		e.InferenceProfile, e.ChannelMode = true, channelSingle
		e.InferencePort, e.ListenerInode = r.ExpectedInferencePort, r.ExpectedListenerInode
		e.HostSysctls = &VsockSysctls{ChildNSMode: s.ChildNSMode, NSMode: s.NSMode, G2HFallback: g2h}
	default:
		return Result{}, refuse("profile %q", r.ExpectedProfile)
	}

	var err error
	if e.HostNetNS, err = vsockproof.NetNSInode(h.ProcRoot, 1); err != nil {
		return Result{}, fmt.Errorf("%w: host root netns: %w", ErrNetNS, err)
	}
	// The dump below is of this process's own namespace.
	if own, err := os.Readlink(filepath.Join(h.ProcRoot, "self", "ns", "net")); err != nil || own != e.HostNetNS {
		return Result{}, fmt.Errorf("%w: the verifier is not in the host root netns (%q, %v)", ErrNetNS, own, err)
	}
	global, err := h.HostVsock()
	if err != nil {
		return Result{}, fmt.Errorf("%w: host vsock dump: %w", ErrForeignVsock, err)
	}
	e.GlobalVsockInodes = vsockproof.InodeSet(global)

	if e.Shim, err = h.findShim(r.Namespace, id); err != nil {
		return Result{}, err
	}
	if _, err := vsockproof.VerifyShimProcess(h.ProcRoot, vsockproof.ShimProcessOptions{
		ShimPID: e.Shim.PID, ExpectedExe: isolatedproto.KataShimExe}); err != nil {
		return Result{}, err
	}
	if e.VirtiofsOpts, err = h.mountProofs(r, id); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrVirtiofs, err)
	}
	e.VirtiofsOpts.ChildUnixTable, e.VirtiofsOpts.SocketDomain, e.VirtiofsOpts.ExportNSPID = r.ChildUnix, h.SocketDomain, e.Shim.PID
	return Verify(e)
}

// mountProofs derives what may be mounted in the sandbox's virtiofs share: the pinned gate from
// this program's own location, the output directory from the descriptor the caller holds, and
// the rootfs from snapshot ids beneath the fixed snapshot directory.
func (h Host) mountProofs(r isolatedproto.LiveRequest, id string) (vsockproof.VirtiofsOptions, error) {
	var none vsockproof.VirtiofsOptions
	if err := vsockproof.CheckGateFile(h.Gate, h.GateOwner); err != nil {
		return none, err
	}
	if h.Output == nil {
		return none, refuse("no output directory descriptor")
	}
	out, err := vsockproof.OwnedDirPath(h.Output)
	if err != nil {
		return none, err
	}
	if filepath.Base(out) != isolatedproto.OutputDirName || filepath.Base(filepath.Dir(out)) != r.Generation {
		return none, refuse("the output directory is not this generation's")
	}
	return MountProofs(id, r.Rootfs, h.Gate, out), nil
}

// findShim returns the one shim of container id. No match and several matches both refuse.
func (h Host) findShim(ns, id string) (procident.ProcRef, error) {
	pids, err := procident.FindShims(h.ProcRoot, ns, id)
	if err != nil {
		return procident.ProcRef{}, fmt.Errorf("%w: find shim: %w", ErrIdentity, err)
	}
	if len(pids) != 1 {
		return procident.ProcRef{}, fmt.Errorf("%w: found %d shims of %s, want exactly 1", ErrIdentity, len(pids), id)
	}
	ref, err := procident.Observe(h.ProcRoot, pids[0])
	if err != nil {
		return procident.ProcRef{}, fmt.Errorf("%w: shim: %w", ErrIdentity, err)
	}
	return ref, nil
}

// VerifyTeardown verifies that none of the recorded process instances of a generation, no other
// process naming it and none of its mounts remain. Anything unreadable fails.
func (h Host) VerifyTeardown(r isolatedproto.TeardownRequest) error {
	if !isolatedproto.ValidSandboxGeneration(r.Generation) || !isolatedproto.ValidNamespace(r.Namespace) {
		return refuse("generation %q, namespace %q", r.Generation, r.Namespace)
	}
	if !filepath.IsAbs(r.ExpectedScratchDir) || filepath.Clean(r.ExpectedScratchDir) != r.ExpectedScratchDir ||
		filepath.Base(r.ExpectedScratchDir) != r.Generation {
		return refuse("scratch dir %q is not this generation's", r.ExpectedScratchDir)
	}
	for _, p := range r.ExpectedProcs {
		if !p.Valid() {
			return refuse("process reference %+v", p)
		}
	}
	// A wrong or unmounted proc root would make every process look gone.
	if _, err := os.Stat(filepath.Join(h.ProcRoot, "self")); err != nil {
		return fmt.Errorf("proc root unusable: %w", err)
	}
	var errs []error
	for _, p := range r.ExpectedProcs {
		if err := procident.Gone(h.ProcRoot, p); err != nil {
			errs = append(errs, fmt.Errorf("pid %d: %w", p.PID, err))
		}
	}
	id := isolatedproto.ContainerID(r.Generation)
	errs = append(errs, procident.ScanMarkers(h.ProcRoot, []string{id}))
	for _, who := range []string{"self", "1"} {
		errs = append(errs, h.noMounts(who, r.Generation, id, r.ExpectedScratchDir))
	}
	return errors.Join(errs...)
}

// noMounts fails if a mount of the sandbox is visible to process who: one with the container id
// in its path, the generation's own namespace or gate mount, or one at or beneath the scratch dir.
func (h Host) noMounts(who, gen, id, scratch string) error {
	ms, err := vsockproof.ReadMounts(filepath.Join(h.ProcRoot, who, "mountinfo"))
	if err != nil {
		return err
	}
	if len(ms) == 0 {
		return fmt.Errorf("mountinfo of %s is empty", who)
	}
	var errs []error
	for _, m := range ms {
		m.Point = strings.TrimSuffix(m.Point, "//deleted") // the mount point was unlinked meanwhile
		if slices.Contains(strings.Split(m.Point, "/"), id) || m.FSType == "nsfs" && filepath.Base(m.Point) == gen ||
			filepath.Base(m.Point) == vsockproof.GateName && filepath.Base(filepath.Dir(m.Point)) == vsockproof.GateDir(gen) ||
			m.Point == scratch || strings.HasPrefix(m.Point, scratch+"/") {
			errs = append(errs, fmt.Errorf("%s is still mounted (%s)", m.Point, m.FSType))
		}
	}
	return errors.Join(errs...)
}
