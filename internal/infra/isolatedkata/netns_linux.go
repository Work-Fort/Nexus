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
	c, err := vsockproof.CreateLocalChild(n.Roots, gen, vsockproof.CreateOptions{Listen: false})
	if err != nil {
		return nil, err
	}
	if err := vsockproof.VerifyChildNS(c.NS); err != nil {
		_ = c.NS.Close()
		_ = n.Roots.Teardown(gen)
		return nil, err
	}
	return vsockChild{c}, nil
}
func (n VsockNetNS) Teardown(gen string) error { return n.Roots.Teardown(gen) }
func (n VsockNetNS) Orphans(live map[string]bool) ([]string, error) {
	return n.Roots.Orphans(live)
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
