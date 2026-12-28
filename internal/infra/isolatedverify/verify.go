// SPDX-License-Identifier: Apache-2.0

// Package isolatedverify is the live host and guest verifier of an offline
// Kata isolated sandbox (KATA_OFFLINE profile, QEMU/KVM only). Every check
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
	vmmQEMU     = "qemu"
	channelNone = "NONE"
)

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
	ChannelMode     string
	HostListeners   []vsockproof.VsockSocket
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
	if e.ChannelMode != channelNone {
		return Result{}, fmt.Errorf("%w: channel mode %q", ErrChannel, e.ChannelMode)
	}
	if err := vsockproof.VerifyListeners(vsockproof.ModeOffline, e.HostListeners, 0); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrChannel, err)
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
