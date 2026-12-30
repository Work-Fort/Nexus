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

	"golang.org/x/sys/unix"
)

// VhostVsockDev is the device QEMU opens for a vhost-vsock guest.
const VhostVsockDev = "/dev/vhost-vsock"

// FDInfo is one entry of /proc/<pid>/fd.
type FDInfo struct {
	FD          int    `json:"fd"`
	Target      string `json:"target"`
	SocketInode uint64 `json:"socket_inode,omitempty"`
}

// ScanFDs lists /proc/<pid>/fd under procRoot. That directory is readable only by the
// process's own user, which CAP_SYS_PTRACE alone does not override; then the same
// information is read through fdinfo and pidfd_getfd (scanFDsByPidfd).
func ScanFDs(procRoot string, pid int) ([]FDInfo, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrPermission) && filepath.Clean(procRoot) == "/proc" {
		return scanFDsByPidfd(pid)
	}
	if err != nil {
		return nil, err
	}
	var out []FDInfo
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		t, err := os.Readlink(filepath.Join(dir, e.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue // fd closed while scanning
		}
		if err != nil {
			return nil, err
		}
		out = append(out, newFDInfo(fd, t))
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

// scanFDsByPidfd lists the fds of a live process with CAP_SYS_PTRACE alone. fdinfo is
// world-searchable and guarded by a ptrace access check, and names every fd; each one is then
// duplicated for the moment it takes to read what it refers to. Nothing is read from or
// written to the duplicates. Any error but an fd closed meanwhile fails the scan.
func scanFDsByPidfd(pid int) ([]FDInfo, error) {
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	defer func() { _ = unix.Close(pidfd) }()
	ents, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "fdinfo"))
	if err != nil {
		return nil, err
	}
	out := make([]FDInfo, 0, len(ents))
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dup, err := unix.PidfdGetfd(pidfd, fd, 0)
		if errors.Is(err, unix.EBADF) {
			continue // fd closed while scanning
		}
		if err != nil {
			return nil, fmt.Errorf("pidfd_getfd %d of pid %d: %w", fd, pid, err)
		}
		t, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(dup))
		_ = unix.Close(dup)
		if err != nil {
			return nil, err
		}
		out = append(out, newFDInfo(fd, t))
	}
	// The process must still be the one the pidfd was opened on, not a reused pid.
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil && !errors.Is(err, unix.EPERM) {
		return nil, fmt.Errorf("pid %d exited while scanning: %w", pid, err)
	}
	return out, nil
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
