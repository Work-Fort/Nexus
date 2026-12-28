// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// VhostVsockDev is the device QEMU opens for a vhost-vsock guest.
const VhostVsockDev = "/dev/vhost-vsock"

// FDInfo is one entry of /proc/<pid>/fd.
type FDInfo struct {
	FD          int    `json:"fd"`
	Target      string `json:"target"`
	SocketInode uint64 `json:"socket_inode,omitempty"`
}

// ScanFDs lists /proc/<pid>/fd under procRoot.
func ScanFDs(procRoot string, pid int) ([]FDInfo, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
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
		if err != nil {
			continue // fd closed while scanning
		}
		fi := FDInfo{FD: fd, Target: t}
		if s, ok := strings.CutPrefix(t, "socket:["); ok {
			if n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 64); err == nil {
				fi.SocketInode = n
			}
		}
		out = append(out, fi)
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
