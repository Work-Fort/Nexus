// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"os"
	"strconv"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// VsockNetNS creates Option 2 child namespaces with vsockproof.CreateLocalChild
// (disposable parent with child_ns_mode=local, child C with g2h_fallback=0, host root
// untouched, C bind-mounted under Roots.NetNS).
type VsockNetNS struct{ Roots vsockproof.Roots }

// DefaultNetNSRoot is where isolated child namespaces are bind-mounted when
// Roots.NetNS is empty.
const DefaultNetNSRoot = vsockproof.IsolatedNetNSRoot

func (n VsockNetNS) roots() vsockproof.Roots {
	r := n.Roots
	if r.NetNS == "" {
		r.NetNS = DefaultNetNSRoot
	}
	return r
}

// Path returns the bind-mount path of a generation's child netns.
func (n VsockNetNS) Path(gen string) (string, error) { return n.roots().NSPath(gen) }

type vsockChild struct{ c *vsockproof.Child }

func (v vsockChild) Path() string { return v.c.Path }
func (v vsockChild) Inode() string {
	fi, err := v.c.NS.Stat()
	if err != nil {
		return ""
	}
	return "net:[" + strconv.FormatUint(inode(fi), 10) + "]"
}
func (v vsockChild) DumpVsock() ([]vsockproof.VsockSocket, error) {
	return vsockproof.DumpVsock(v.c.NS)
}
func (v vsockChild) UnixTable() ([]byte, error) { return vsockproof.ReadNetNSUnixTable(v.c.NS) }
func (v vsockChild) Close() error               { return v.c.NS.Close() }

func (n VsockNetNS) Create(gen string) (ChildNS, error) {
	c, err := vsockproof.CreateLocalChild(n.roots(), gen, vsockproof.CreateOptions{Listen: false})
	if err != nil {
		return nil, err
	}
	if err := vsockproof.VerifyChildNS(c.NS); err != nil {
		_ = c.NS.Close()
		_ = n.roots().Teardown(gen)
		return nil, err
	}
	return vsockChild{c}, nil
}

// DumpVsockAt opens the bind-mounted netns file at path and dumps its vsock sockets.
func (n VsockNetNS) DumpVsockAt(path string) ([]vsockproof.VsockSocket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return vsockproof.DumpVsock(f)
}

// BindGate mounts the pinned gate at source read-only for gen.
func (n VsockNetNS) BindGate(gen, source string) (string, error) {
	return n.roots().BindGate(gen, source)
}
func (n VsockNetNS) Teardown(gen string) error { return n.roots().Teardown(gen) }
func (n VsockNetNS) Orphans(live map[string]bool) ([]string, error) {
	return n.roots().Orphans(live)
}
func (n VsockNetNS) HostInode() (string, error) { return vsockproof.NetNSInode("/proc", os.Getpid()) }
func (n VsockNetNS) HostVsock() ([]vsockproof.VsockSocket, error) {
	f, err := os.Open("/proc/1/ns/net")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return vsockproof.DumpVsock(f)
}
