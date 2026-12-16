// SPDX-License-Identifier: Apache-2.0

package dnslink

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// fakeHandle holds at most one link, named Name.
type fakeHandle struct {
	link   netlink.Link
	up     bool
	addrs  []netlink.Addr
	addErr error
	calls  []string
}

func (f *fakeHandle) LinkByName(string) (netlink.Link, error) {
	if f.link == nil {
		return nil, netlink.LinkNotFoundError{}
	}
	return f.link, nil
}

func (f *fakeHandle) LinkAdd(link netlink.Link) error {
	f.calls = append(f.calls, "add")
	if f.addErr != nil {
		return f.addErr
	}
	link.Attrs().Index = 7
	f.link = link
	return nil
}

func (f *fakeHandle) LinkDel(netlink.Link) error {
	f.calls = append(f.calls, "del")
	f.link = nil
	return nil
}

func (f *fakeHandle) LinkSetUp(netlink.Link) error {
	f.up = true
	return nil
}

func (f *fakeHandle) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	return append([]netlink.Addr(nil), f.addrs...), nil
}

func (f *fakeHandle) AddrAdd(_ netlink.Link, addr *netlink.Addr) error {
	f.calls = append(f.calls, "addr-add")
	f.addrs = append(f.addrs, *addr)
	return nil
}

func (f *fakeHandle) AddrDel(_ netlink.Link, addr *netlink.Addr) error {
	f.calls = append(f.calls, "addr-del")
	for i := range f.addrs {
		if f.addrs[i].Equal(*addr) {
			f.addrs = append(f.addrs[:i], f.addrs[i+1:]...)
			return nil
		}
	}
	return unix.EADDRNOTAVAIL
}

func dummy() netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: Name, Index: 3}}
}

func address(cidr string, scope int) netlink.Addr {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: ipNet.Mask}, Scope: scope}
}

func TestSetup(t *testing.T) {
	global, link := unix.RT_SCOPE_UNIVERSE, unix.RT_SCOPE_LINK
	tests := []struct {
		name  string
		link  netlink.Link
		addrs []netlink.Addr
		calls string
	}{
		{"no link", nil, nil, "add addr-add"},
		{"complete link", dummy(), []netlink.Addr{address(Address, global)}, ""},
		{"no address", dummy(), nil, "addr-add"},
		{"other address", dummy(), []netlink.Addr{address("192.0.2.1/24", global)}, "addr-del addr-add"},
		{"extra address", dummy(), []netlink.Addr{address(Address, global), address("192.0.2.1/32", global)}, "addr-del"},
		{"link scope", dummy(), []netlink.Addr{address(Address, link)}, "addr-del addr-add"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeHandle{link: tt.link, addrs: tt.addrs}
			if err := setup(f); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(f.calls, " "); got != tt.calls {
				t.Errorf("calls %q, want %q", got, tt.calls)
			}
			if !f.up {
				t.Error("link is not up")
			}
			want := address(Address, global)
			if len(f.addrs) != 1 || !f.addrs[0].Equal(want) || f.addrs[0].Scope != want.Scope {
				t.Errorf("addresses %v, want only %v", f.addrs, want)
			}
		})
	}
}

func TestSetupCreateFails(t *testing.T) {
	f := &fakeHandle{addErr: unix.EOPNOTSUPP}
	if err := setup(f); !errors.Is(err, unix.EOPNOTSUPP) {
		t.Fatalf("err = %v, want EOPNOTSUPP", err)
	}
}

func TestRefusesOtherLinkType(t *testing.T) {
	f := &fakeHandle{link: &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: Name, Index: 3}}}
	if err := setup(f); err == nil {
		t.Error("setup accepted a bridge")
	}
	if err := remove(f); err == nil {
		t.Error("remove accepted a bridge")
	}
	if _, err := index(f); err == nil {
		t.Error("index accepted a bridge")
	}
	if f.up || len(f.calls) != 0 {
		t.Errorf("the bridge was changed: up %v, calls %v", f.up, f.calls)
	}
}

func TestRemoveAndIndex(t *testing.T) {
	f := &fakeHandle{link: dummy()}
	if i, err := index(f); i != 3 || err != nil {
		t.Errorf("index = %d, %v, want 3", i, err)
	}
	for range 2 { // the second time there is no link
		if err := remove(f); err != nil {
			t.Fatal(err)
		}
	}
	if i, err := index(f); i != 0 || err != nil {
		t.Errorf("index = %d, %v, want 0", i, err)
	}
	if got := strings.Join(f.calls, " "); got != "del" {
		t.Errorf("calls %q, want one del", got)
	}
}

const inNetnsEnv = "NEXUS_TEST_DNSLINK_NETNS"

// TestKernel runs the tests below against the kernel, in new user and network
// namespaces.
func TestKernel(t *testing.T) {
	if os.Getenv(inNetnsEnv) == "" {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestKernel$", "-test.v")
		cmd.Env = append(os.Environ(), inNetnsEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Skipf("can't create namespaces: %v", err)
		}
		t.Logf("in the namespaces:\n%s", out)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	t.Run("bridge is refused", func(t *testing.T) {
		bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: Name}}
		if err := netlink.LinkAdd(bridge); err != nil {
			t.Skipf("can't create a bridge: %v", err)
		}
		if err := Setup(); err == nil {
			t.Error("Setup accepted a bridge")
		}
		if err := Remove(); err == nil {
			t.Error("Remove accepted a bridge")
		}
		if err := netlink.LinkDel(bridge); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("dummy", func(t *testing.T) {
		probe := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "probe"}}
		if err := netlink.LinkAdd(probe); err != nil {
			t.Skipf("can't create a dummy link: %v", err)
		}

		if err := Setup(); err != nil {
			t.Fatal(err)
		}
		first := checkLink(t)

		// Damage the link. Setup must repair it and keep it.
		link, err := netlink.LinkByName(Name)
		if err != nil {
			t.Fatal(err)
		}
		good, bad := address(Address, unix.RT_SCOPE_UNIVERSE), address(Address, unix.RT_SCOPE_LINK)
		if err := errors.Join(netlink.AddrDel(link, &good), netlink.AddrAdd(link, &bad), netlink.LinkSetDown(link)); err != nil {
			t.Fatal(err)
		}
		if err := Setup(); err != nil {
			t.Fatal(err)
		}
		if second := checkLink(t); second != first {
			t.Errorf("index %d after the repair, want %d", second, first)
		}

		for range 2 {
			if err := Remove(); err != nil {
				t.Fatal(err)
			}
		}
		if i, err := Index(); i != 0 || err != nil {
			t.Errorf("index = %d, %v after Remove, want 0", i, err)
		}
	})
}

// checkLink checks the state and address of the link and returns its index.
func checkLink(t *testing.T) int {
	t.Helper()
	link, err := netlink.LinkByName(Name)
	if err != nil {
		t.Fatal(err)
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		t.Error("link is not up")
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0].IPNet.String() != Address || addrs[0].Scope != unix.RT_SCOPE_UNIVERSE {
		t.Errorf("addresses %v, want only %s with global scope", addrs, Address)
	}
	i, err := Index()
	if err != nil || i != link.Attrs().Index {
		t.Errorf("Index = %d, %v, want %d", i, err, link.Attrs().Index)
	}
	return i
}
