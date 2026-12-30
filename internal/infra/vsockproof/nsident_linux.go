// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// initUserNSIno is the inode of the initial user namespace, fixed by the kernel
// (PROC_USER_INIT_INO). It is what /proc/1/ns/user names, but reading that link needs ptrace
// access to pid 1, which the namespace helper must not have.
const initUserNSIno = 0xEFFFFFFD

// nsID identifies a namespace.
type nsID struct{ dev, ino uint64 }

// netNSIdent is a network namespace and the user namespace that owns it.
type netNSIdent struct{ net, owner nsID }

func fdNSID(fd int) (nsID, error) {
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return nsID{}, err
	}
	if int64(sfs.Type) != unix.NSFS_MAGIC {
		return nsID{}, fmt.Errorf("%w: not a namespace handle", ErrRefused)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nsID{}, err
	}
	return nsID{dev: uint64(st.Dev), ino: st.Ino}, nil
}

// identifyNetNS reads the identity of ns and of its owner from the kernel. It needs no
// capability. An owner outside the caller's own user namespace cannot be read and refuses.
func identifyNetNS(ns *os.File) (netNSIdent, error) {
	var id netNSIdent
	var err error
	if id.net, err = fdNSID(int(ns.Fd())); err != nil {
		return netNSIdent{}, err
	}
	owner, err := unix.IoctlRetInt(int(ns.Fd()), unix.NS_GET_USERNS)
	if err != nil {
		return netNSIdent{}, fmt.Errorf("%w: owning user namespace unknown: %w", ErrRefused, err)
	}
	defer func() { _ = unix.Close(owner) }()
	if id.owner, err = fdNSID(owner); err != nil {
		return netNSIdent{}, err
	}
	return id, nil
}

// identifyThreadNetNS identifies the calling thread's own network namespace.
func identifyThreadNetNS() (netNSIdent, error) {
	f, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return netNSIdent{}, err
	}
	defer func() { _ = f.Close() }()
	return identifyNetNS(f)
}

// verifyOwner requires a namespace to belong to the user namespace with inode userNS. Anyone
// with the uid that made another user namespace can enter the namespaces that one owns.
func verifyOwner(what string, id netNSIdent, userNS uint64) error {
	if id.net.ino == 0 || id.owner.ino != userNS {
		return fmt.Errorf("%w: %s is owned by user namespace %d, not %d", ErrRefused, what, id.owner.ino, userNS)
	}
	return nil
}
