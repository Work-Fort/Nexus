// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/procident"
)

// VhostVsockDev is the device QEMU opens for a vhost-vsock guest.
const VhostVsockDev = "/dev/vhost-vsock"

// FDInfo is one entry of /proc/<pid>/fd.
type FDInfo struct {
	FD          int    `json:"fd"`
	Target      string `json:"target"`
	SocketInode uint64 `json:"socket_inode,omitempty"`
}

const (
	// maxFDScanPasses bounds how often a process whose descriptors change is scanned afresh.
	maxFDScanPasses = 3
	fdScanPause     = 10 * time.Millisecond
)

// ErrFDChurn means that no pass saw a descriptor table that held still. The scan proves nothing.
var ErrFDChurn = errors.New("vsockproof: descriptors changed during every scan")

// errFDClosed is a descriptor that was listed and then gone.
var errFDClosed = errors.New("descriptor closed while scanning")

// ScanFDs is ScanInstanceFDs of the process that holds pid now.
func ScanFDs(procRoot string, pid int) ([]FDInfo, error) {
	ref, err := procident.Observe(procRoot, pid)
	if err != nil {
		return nil, err
	}
	return ScanInstanceFDs(procRoot, ref)
}

// ScanInstanceFDs lists the open descriptors of exactly the process ref. /proc/<pid>/fd is
// readable only by the process's own user, which CAP_SYS_PTRACE alone does not override; then
// the same is read through fdinfo and pidfd_getfd (pidfdFDs).
//
// The result is one complete pass during which ref lived and no listed descriptor went away. A
// pass with a vanished descriptor is discarded, and ErrFDChurn returned after maxFDScanPasses.
// Any other error, and an empty table (that of an exiting process), fails at once.
func ScanInstanceFDs(procRoot string, ref procident.ProcRef) ([]FDInfo, error) {
	if !ref.Valid() {
		return nil, fmt.Errorf("%w: %+v", procident.ErrIdentity, ref)
	}
	dir := filepath.Join(procRoot, strconv.Itoa(ref.PID))
	src := fdSource{
		observe: func() (procident.ProcRef, error) { return procident.Observe(procRoot, ref.PID) },
		exited:  func() error { return nil },
		pass:    func() ([]FDInfo, error) { return readFDDir(filepath.Join(dir, "fd"), os.Readlink) },
	}
	if filepath.Clean(procRoot) == "/proc" {
		pidfd, err := unix.PidfdOpen(ref.PID, 0)
		if err != nil {
			return nil, fmt.Errorf("pidfd_open %d: %w", ref.PID, err)
		}
		defer func() { _ = unix.Close(pidfd) }()
		src.exited = func() error { return pidfdExited(pidfd) }
		if _, err := os.ReadDir(filepath.Join(dir, "fd")); errors.Is(err, fs.ErrPermission) {
			src.pass = pidfdFDs{dir: filepath.Join(dir, "fdinfo"), pidfd: pidfd, getfd: unix.PidfdGetfd, readlink: os.Readlink}.read
		}
	}
	return src.scan(ref)
}

// fdSource is how scan observes one process.
type fdSource struct {
	observe func() (procident.ProcRef, error)
	exited  func() error // fails once the process has exited
	pass    func() ([]FDInfo, error)
}

func (s fdSource) scan(ref procident.ProcRef) ([]FDInfo, error) {
	for n := range maxFDScanPasses {
		if n > 0 {
			time.Sleep(fdScanPause)
		}
		if err := s.same(ref); err != nil {
			return nil, err
		}
		fds, err := s.pass()
		// Identity first: the descriptors of a process that exits vanish as well.
		if ierr := s.same(ref); ierr != nil {
			return nil, ierr
		}
		if errors.Is(err, errFDClosed) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(fds) == 0 {
			return nil, fmt.Errorf("pid %d has no descriptors, as an exiting process", ref.PID)
		}
		return fds, nil
	}
	return nil, fmt.Errorf("%w: pid %d, %d passes", ErrFDChurn, ref.PID, maxFDScanPasses)
}

// same requires the process to be ref and alive. An exited process that was not reaped yet
// still has its start time, so both are checked.
func (s fdSource) same(ref procident.ProcRef) error {
	now, err := s.observe()
	if err != nil {
		return err
	}
	if now != ref {
		return fmt.Errorf("%w: pid %d was reused", procident.ErrIdentity, ref.PID)
	}
	if err := s.exited(); err != nil {
		return fmt.Errorf("%w: pid %d: %w", procident.ErrIdentity, ref.PID, err)
	}
	return nil
}

// pidfdExited fails if the process of pidfd has exited; a pidfd is readable from then on.
func pidfdExited(pidfd int) error {
	for {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll pidfd: %w", err)
		}
		if n != 0 {
			return errors.New("process exited")
		}
		return nil
	}
}

// eachFD calls fn for every descriptor listed in dir. dir stays open meanwhile, so that a
// process scanning itself does not see its own handle vanish.
func eachFD(dir string, fn func(fd int) error) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		fd, err := strconv.Atoi(name)
		if err != nil {
			return fmt.Errorf("descriptor name %q: %w", name, err)
		}
		if err := fn(fd); err != nil {
			return err
		}
	}
	return nil
}

func readFDDir(dir string, readlink func(string) (string, error)) ([]FDInfo, error) {
	var out []FDInfo
	err := eachFD(dir, func(fd int) error {
		t, err := readlink(filepath.Join(dir, strconv.Itoa(fd)))
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: fd %d", errFDClosed, fd)
		}
		if err != nil {
			return err
		}
		out = append(out, newFDInfo(fd, t))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func newFDInfo(fd int, target string) FDInfo {
	fi := FDInfo{FD: fd, Target: target}
	if s, ok := strings.CutPrefix(target, "socket:["); ok {
		if n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 64); err == nil {
			fi.SocketInode = n
		}
	}
	return fi
}

// pidfdFDs reads the descriptors of a live process with CAP_SYS_PTRACE alone. fdinfo is
// world-searchable and guarded by a ptrace access check, and names every descriptor; each one
// is then duplicated (close-on-exec) for the moment it takes to read what it refers to. Nothing
// is read from or written to a duplicate, and none outlives its own read.
type pidfdFDs struct {
	dir      string // /proc/<pid>/fdinfo
	pidfd    int
	getfd    func(pidfd, fd, flags int) (int, error)
	readlink func(string) (string, error)
}

func (p pidfdFDs) read() ([]FDInfo, error) {
	var out []FDInfo
	err := eachFD(p.dir, func(fd int) error {
		t, err := p.target(fd)
		if err != nil {
			return err
		}
		out = append(out, newFDInfo(fd, t))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (p pidfdFDs) target(fd int) (string, error) {
	dup, err := p.getfd(p.pidfd, fd, 0)
	if errors.Is(err, unix.EBADF) {
		return "", fmt.Errorf("%w: fd %d", errFDClosed, fd)
	}
	if err != nil {
		return "", fmt.Errorf("pidfd_getfd %d: %w", fd, err)
	}
	defer func() { _ = unix.Close(dup) }()
	return p.readlink("/proc/self/fd/" + strconv.Itoa(dup))
}

// NetNSInode returns the inode of /proc/<pid>/ns/net (e.g. "net:[4026531840]").
func NetNSInode(procRoot string, pid int) (string, error) {
	return os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "ns", "net"))
}

// VerifyNoForeignVsockFDs checks that every socket fd of a shim or QEMU
// process that is an AF_VSOCK socket belongs to child C's sock_diag dump.
// globalInodes holds the vsock socket inodes seen by sock_diag in the host
// root netns; childInodes those seen inside C. A socket fd in globalInodes,
// or a vsock-looking fd missing from childInodes, is an inherited global
// vsock FD and fails the proof.
func VerifyNoForeignVsockFDs(fds []FDInfo, globalInodes, childInodes map[uint64]bool) error {
	for _, f := range fds {
		if f.SocketInode == 0 {
			continue
		}
		if globalInodes[f.SocketInode] && !childInodes[f.SocketInode] {
			return fmt.Errorf("%w: fd %d is global-netns vsock socket inode %d", ErrRefused, f.FD, f.SocketInode)
		}
	}
	return nil
}

// InodeSet turns a sock_diag dump into a set of socket inodes.
func InodeSet(socks []VsockSocket) map[uint64]bool {
	m := make(map[uint64]bool, len(socks))
	for _, s := range socks {
		m[uint64(s.Inode)] = true
	}
	return m
}

// HasVhostVsock reports whether a process holds /dev/vhost-vsock open.
func HasVhostVsock(fds []FDInfo) bool {
	for _, f := range fds {
		if f.Target == VhostVsockDev {
			return true
		}
	}
	return false
}
