// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// buildTimeout bounds the child process of BuildInUserNS.
const buildTimeout = 15 * time.Second

// BuildInUserNS makes C for a caller that is not root and holds only CAP_SYS_ADMIN.
//
// The kernel lets a process write /proc/sys/net of a namespace only as root or with
// CAP_NET_ADMIN over the user namespace that owns it, so such a caller cannot set
// child_ns_mode or g2h_fallback in a namespace it unshares directly. Instead this process runs
// itself again (selfArgs, which must end in ServeBuild) in a new user namespace together with
// P. There it has every capability over P and C, and none over the host. It sends back one
// handle to C and exits; the caller verifies C and bind-mounts it.
func BuildInUserNS(selfArgs ...string) (*os.File, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsockproof: socketpair: %w", err)
	}
	mine, theirs := os.NewFile(uintptr(pair[0]), "build"), os.NewFile(uintptr(pair[1]), "build-child")
	defer func() { _ = mine.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", selfArgs...)
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{theirs} // fd 3
	var stderr strings.Builder
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}},
	}
	err = startMapped(cmd)
	_ = theirs.Close() // the child's exit must end the receive below
	if err != nil {
		return nil, fmt.Errorf("vsockproof: start user namespace: %w", err)
	}
	_, files, rerr := RecvFDs(mine, 1)
	if werr := cmd.Wait(); werr != nil {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, fmt.Errorf("vsockproof: build C in a user namespace: %w: %s", werr, strings.TrimSpace(stderr.String()))
	}
	if rerr != nil {
		return nil, rerr
	}
	return files[0], nil
}

// startMapped starts cmd, whose uid_map this process must write. A program with file
// capabilities is not dumpable, which makes its and its forks' /proc files root's; it is made
// dumpable only while the child is set up. Tracing it still needs its capabilities.
func startMapped(cmd *exec.Cmd) error {
	was, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return err
	}
	if was != 1 {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
			return err
		}
		defer func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }()
	}
	return cmd.Start()
}

// ServeBuild is the child half of BuildInUserNS: it makes C out of the namespace it was started
// in and sends a handle to it on fd 3.
func ServeBuild() error { return serveBuild(unshareChild) }

func serveBuild(build func() (*os.File, error)) error {
	sock := os.NewFile(3, "build")
	if sock == nil {
		return errors.New("vsockproof: no socket on fd 3")
	}
	defer func() { _ = sock.Close() }()
	runtime.LockOSThread() // never unlocked: the thread ends up in C
	ns, err := build()
	if err != nil {
		return err
	}
	defer func() { _ = ns.Close() }()
	return SendFDs(sock, nil, ns)
}
