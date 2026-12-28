// SPDX-License-Identifier: Apache-2.0

// Package isolatedverify is the live host and guest verifier of a Kata isolated
// sandbox (KATA_OFFLINE and KATA_INFERENCE profiles, QEMU/KVM only). Every check
// fails closed. It reads a proc tree and the values its caller collected, and
// changes nothing.
package isolatedverify

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// One sentinel per refused property.
var (
	ErrUnsupportedVMM = errors.New("isolated verify: unsupported VMM")
	ErrVMMMismatch    = errors.New("isolated verify: configured VMM differs from required VMM")
	ErrNoKVM          = errors.New("isolated verify: VMM has no active KVM guest")
	ErrNetNS          = errors.New("isolated verify: wrong network namespace")
	ErrForeignVsock   = errors.New("isolated verify: foreign vsock fd")
	ErrVirtiofs       = errors.New("isolated verify: virtiofsd not confined")
	ErrGuestNetwork   = errors.New("isolated verify: guest not proven isolated")
	ErrChannel        = errors.New("isolated verify: host channel present")
)

const (
	vmmQEMU       = "qemu"
	channelNone   = "NONE"
	channelSingle = "SINGLE_ENDPOINT"

	// minInferencePort is the lowest inference port; 1024 is the Kata agent control port.
	minInferencePort = 1025
)

// VsockSysctls are the vsock sysctls observed in the host root netns.
type VsockSysctls struct {
	ChildNSMode, NSMode string
	G2HFallback         int
}

// Expect is what the caller requires of, and observed about, one sandbox.
type Expect struct {
	ProcRoot      string
	ShimPID       int    // already verified, see vsockproof.VerifyShimProcess
	ChildNetNS    string // as returned by vsockproof.NetNSInode
	HostNetNS     string
	ConfiguredVMM string
	RequiredVMM   string
	// VirtiofsExports are the expected exports; none fails closed (ErrVirtiofs).
	VirtiofsExports []string
	VirtiofsOpts    vsockproof.VirtiofsOptions
	GuestReport     string // isogate.Report output
	HostKernel      string // release or /proc/version line
	// InferenceProfile is true only for KATA_INFERENCE, which requires ChannelMode
	// SINGLE_ENDPOINT, InferencePort and HostSysctls; otherwise the offline rules
	// apply (ChannelMode NONE, no listener, no port).
	InferenceProfile bool
	InferencePort    uint32
	HostSysctls      *VsockSysctls
	ChannelMode      string
	// HostListeners is the dump of the host-side vsock sockets of the child netns.
	HostListeners []vsockproof.VsockSocket
	// Vsock socket inodes from sock_diag in the host root netns and inside
	// the child netns. Both must be non-nil (empty is fine): nil means no
	// dump was taken.
	GlobalVsockInodes map[uint64]bool
	ChildVsockInodes  map[uint64]bool
}

// Result is what was verified.
type Result struct {
	VMMPID       int
	VirtiofsdPID int // 0 if the virtiofsd check was skipped
	VMM          string
	KVM          vsockproof.KVMState
	GuestKernel  string
	GuestCID     uint32 // KATA_INFERENCE only: the VMM's configured guest CID
}

// verifyChannel enforces the host channel policy of the sandbox's profile.
func verifyChannel(e Expect) error {
	if !e.InferenceProfile {
		if e.ChannelMode != channelNone || e.InferencePort != 0 {
			return fmt.Errorf("%w: channel mode %q, port %d on an offline sandbox", ErrChannel, e.ChannelMode, e.InferencePort)
		}
		if err := vsockproof.VerifyListeners(vsockproof.ModeOffline, e.HostListeners, 0); err != nil {
			return fmt.Errorf("%w: %w", ErrChannel, err)
		}
		return nil
	}
	if e.ChannelMode != channelSingle {
		return fmt.Errorf("%w: channel mode %q on an inference sandbox", ErrChannel, e.ChannelMode)
	}
	if e.InferencePort < minInferencePort {
		return fmt.Errorf("%w: inference port %d (must be >= %d)", ErrChannel, e.InferencePort, minInferencePort)
	}
	var ports []uint32
	for _, s := range e.HostListeners {
		if s.Listening() {
			ports = append(ports, s.SrcPort)
		}
	}
	if len(ports) != 1 || ports[0] != e.InferencePort {
		return fmt.Errorf("%w: vsock listeners on ports %v, want exactly one on %d", ErrChannel, ports, e.InferencePort)
	}
	if h := e.HostSysctls; h == nil || h.ChildNSMode != "global" || h.NSMode != "global" || h.G2HFallback != 1 {
		return fmt.Errorf("%w: host root vsock sysctls unread or drifted: %+v", ErrChannel, h)
	}
	return nil
}

// guestCID reads the one guest-cid of the VMM's vhost-vsock device from its cmdline.
func guestCID(procRoot string, pid int) (uint32, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return 0, fmt.Errorf("%w: VMM cmdline: %w", ErrChannel, err)
	}
	var cids []uint64
	for _, arg := range strings.Split(string(b), "\x00") {
		if !strings.HasPrefix(arg, "vhost-vsock") {
			continue
		}
		for _, opt := range strings.Split(arg, ",") {
			if v, ok := strings.CutPrefix(opt, "guest-cid="); ok {
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil {
					return 0, fmt.Errorf("%w: guest-cid %q", ErrChannel, v)
				}
				cids = append(cids, n)
			}
		}
	}
	// 0-2 are reserved and 0xffffffff is VMADDR_CID_ANY.
	if len(cids) != 1 || cids[0] <= vsockproof.VMAddrCIDHost || cids[0] == 0xffffffff {
		return 0, fmt.Errorf("%w: VMM guest CIDs %v, want exactly one guest CID", ErrChannel, cids)
	}
	return uint32(cids[0]), nil
}

// Verify checks a live sandbox against e. On error the Result is zero.
func Verify(e Expect) (Result, error) {
	for _, v := range []string{e.ConfiguredVMM, e.RequiredVMM} {
		if v == "" {
			return Result{}, fmt.Errorf("%w: VMM not stated", ErrUnsupportedVMM)
		}
	}
	if e.ConfiguredVMM != e.RequiredVMM {
		return Result{}, fmt.Errorf("%w: configured %q, required %q", ErrVMMMismatch, e.ConfiguredVMM, e.RequiredVMM)
	}
	if e.ConfiguredVMM != vmmQEMU {
		return Result{}, fmt.Errorf("%w: %q", ErrUnsupportedVMM, e.ConfiguredVMM)
	}
	if err := verifyChannel(e); err != nil {
		return Result{}, err
	}
	report, err := ParseGuestReport(e.GuestReport)
	if err != nil {
		return Result{}, err
	}
	if err := VerifyGuestReport(report, e.HostKernel); err != nil {
		return Result{}, err
	}
	if !strings.HasPrefix(e.ChildNetNS, "net:[") || !strings.HasPrefix(e.HostNetNS, "net:[") || e.ChildNetNS == e.HostNetNS {
		return Result{}, fmt.Errorf("%w: child and host netns must be known and distinct", ErrNetNS)
	}

	procs, err := descendants(e.ProcRoot, e.ShimPID)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnsupportedVMM, err)
	}
	vmm, err := findVMM(procs, e.ShimPID)
	if err != nil {
		return Result{}, err
	}
	res := Result{VMMPID: vmm, VMM: vmmQEMU, GuestKernel: report.KernelVersion}
	if res.KVM, err = vsockproof.VerifyActiveKVM(e.ProcRoot, vmm); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrNoKVM, err)
	}
	for _, pid := range []int{e.ShimPID, vmm} {
		ns, err := vsockproof.NetNSInode(e.ProcRoot, pid)
		if err != nil {
			return Result{}, fmt.Errorf("%w: read netns of pid %d: %w", ErrNetNS, pid, err)
		}
		if ns != e.ChildNetNS {
			return Result{}, fmt.Errorf("%w: pid %d is not in the sandbox netns", ErrNetNS, pid)
		}
	}
	if e.GlobalVsockInodes == nil || e.ChildVsockInodes == nil {
		return Result{}, fmt.Errorf("%w: vsock socket dumps missing", ErrForeignVsock)
	}
	for _, pid := range []int{e.ShimPID, vmm} {
		fds, err := vsockproof.ScanFDs(e.ProcRoot, pid)
		if err != nil {
			return Result{}, fmt.Errorf("%w: scan fds of pid %d: %w", ErrForeignVsock, pid, err)
		}
		if err := vsockproof.VerifyNoForeignVsockFDs(fds, e.GlobalVsockInodes, e.ChildVsockInodes); err != nil {
			return Result{}, fmt.Errorf("%w: pid %d: %w", ErrForeignVsock, pid, err)
		}
	}
	if len(e.VirtiofsExports) == 0 {
		return Result{}, fmt.Errorf("%w: no expected exports", ErrVirtiofs)
	}
	if res.VirtiofsdPID, err = verifyVirtiofsd(e, procs); err != nil {
		return Result{}, err
	}
	if e.InferenceProfile {
		if res.GuestCID, err = guestCID(e.ProcRoot, vmm); err != nil {
			return Result{}, err
		}
	}
	return res, nil
}

type proc struct {
	pid, ppid int
	comm      string
}

// descendants returns the live processes below root, from stat and comm.
func descendants(procRoot string, root int) ([]proc, error) {
	if root <= 1 {
		return nil, errors.New("no valid shim pid")
	}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	children := map[int][]proc{}
	for _, ent := range ents {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join(procRoot, ent.Name())
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue // exited while scanning
		}
		// "pid (comm) state ppid ...": comm may itself hold ") ".
		f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if len(f) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil {
			continue
		}
		children[ppid] = append(children[ppid], proc{pid, ppid, strings.TrimSpace(string(comm))})
	}
	seen := map[int]bool{root: true}
	var out []proc
	for queue := []int{root}; len(queue) > 0; queue = queue[1:] {
		for _, c := range children[queue[0]] {
			if !seen[c.pid] {
				seen[c.pid] = true
				out = append(out, c)
				queue = append(queue, c.pid)
			}
		}
	}
	return out, nil
}

// findVMM returns the one QEMU child of the shim. Any other VMM anywhere
// below the shim refuses.
func findVMM(procs []proc, shim int) (int, error) {
	var qemu []int
	for _, p := range procs {
		// comm is truncated to 15 bytes ("cloud-hyperviso").
		if strings.HasPrefix(p.comm, "firecracker") || strings.HasPrefix(p.comm, "cloud-hyperv") {
			return 0, fmt.Errorf("%w: shim runs %q", ErrUnsupportedVMM, p.comm)
		}
		if p.ppid == shim && strings.HasPrefix(p.comm, vmmQEMU) {
			qemu = append(qemu, p.pid)
		}
	}
	if len(qemu) != 1 {
		return 0, fmt.Errorf("%w: shim has %d QEMU children, want 1", ErrUnsupportedVMM, len(qemu))
	}
	return qemu[0], nil
}

// verifyVirtiofsd checks the serving virtiofsd: the one virtiofsd below the
// shim with no virtiofsd child (its sandbox forks).
func verifyVirtiofsd(e Expect, procs []proc) (int, error) {
	parents := map[int]bool{}
	for _, p := range procs {
		if p.comm == "virtiofsd" {
			parents[p.ppid] = true
		}
	}
	var leaves []int
	for _, p := range procs {
		if p.comm == "virtiofsd" && !parents[p.pid] {
			leaves = append(leaves, p.pid)
		}
	}
	if len(leaves) != 1 {
		return 0, fmt.Errorf("%w: found %d serving virtiofsd processes, want 1", ErrVirtiofs, len(leaves))
	}
	pid := leaves[0]
	ns, err := vsockproof.NetNSInode(e.ProcRoot, pid)
	if err != nil {
		return 0, fmt.Errorf("%w: read netns of pid %d: %w", ErrVirtiofs, pid, err)
	}
	if ns == e.ChildNetNS || ns == e.HostNetNS {
		return 0, fmt.Errorf("%w: pid %d is not in a private netns", ErrVirtiofs, pid)
	}
	if _, err := vsockproof.VerifyVirtiofsExportsWith(e.ProcRoot, pid, slices.Clone(e.VirtiofsExports), e.VirtiofsOpts); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrVirtiofs, err)
	}
	return pid, nil
}
