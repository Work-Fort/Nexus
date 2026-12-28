// SPDX-License-Identifier: Apache-2.0

// nexus-cni-exec is a multi-call wrapper for CNI plugin execution.
// It is installed as symlinks named after each CNI plugin (e.g., "bridge",
// "host-local"). When invoked, it raises CAP_NET_ADMIN and CAP_SYS_ADMIN
// as ambient capabilities and execs the real plugin from the system CNI
// bin directory. This keeps the main nexus daemon unprivileged while
// giving CNI plugins the capabilities they need.
//
// Usage (via symlink):
//
//	ln -s nexus-cni-exec bridge
//	./bridge  → execs /opt/cni/bin/bridge with elevated caps
//
// The real plugin directory defaults to /opt/cni/bin and can be
// overridden with the NEXUS_CNI_REAL_BIN_DIR environment variable.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/caps"
	"github.com/Work-Fort/Nexus/internal/infra/dnslink"
)

func main() {
	runtime.LockOSThread()
	// Programs found through PATH (iptables, the plugin's own children) come from
	// system directories only, never the caller's PATH.
	_ = os.Setenv("PATH", caps.SafePath)

	pluginName := filepath.Base(os.Args[0])

	// When invoked as "nexus-cni-exec" directly (not via symlink),
	// dispatch subcommands.
	if pluginName == "nexus-cni-exec" {
		if len(os.Args) < 2 {
			fmt.Fprintf(os.Stderr, "nexus-cni-exec: subcommand required\n")
			os.Exit(1)
		}
		switch os.Args[1] {
		case "delete-bridge":
			deleteBridge()
		case "setup-forwarding":
			setupForwarding()
		case "remove-forwarding":
			removeForwarding()
		case "teardown-forwarding":
			teardownForwarding()
		case dnslink.SetupCommand:
			runDNSLink(dnslink.Setup)
		case dnslink.RemoveCommand:
			runDNSLink(dnslink.Remove)
		default:
			fmt.Fprintf(os.Stderr, "nexus-cni-exec: unknown subcommand %q\n", os.Args[1])
			os.Exit(1)
		}
		return
	}

	realDir := os.Getenv("NEXUS_CNI_REAL_BIN_DIR")
	if realDir == "" {
		realDir = "/opt/cni/bin"
	}
	if !validPluginName(pluginName) {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: invalid plugin name %q\n", pluginName)
		os.Exit(1)
	}
	// The plugin and every directory above it must be root-owned and not writable by
	// group or others: otherwise any member of the helper group could point
	// NEXUS_CNI_REAL_BIN_DIR at its own program and run it with these caps.
	realPlugin, err := caps.TrustedExecutable(filepath.Join(realDir, pluginName))
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: real plugin not trusted: %v\n", err)
		os.Exit(1)
	}

	for _, capNum := range []uintptr{unix.CAP_NET_ADMIN, unix.CAP_SYS_ADMIN} {
		if err := caps.RaiseAmbient(capNum); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-cni-exec: %v\n", err)
			os.Exit(1)
		}
	}

	// Replace this process with the real plugin.
	if err := unix.Exec(realPlugin, os.Args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: exec %s: %v\n", realPlugin, err)
		os.Exit(1)
	}
}

// validPluginName reports whether name is a plain CNI plugin file name.
func validPluginName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// validIfName checks that name is a valid Linux interface name:
// alphanumeric, hyphen, or underscore, max 15 chars (IFNAMSIZ - 1).
func validIfName(name string) bool {
	if len(name) == 0 || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// deleteBridge raises CAP_NET_ADMIN and removes interface via vishvananda/netlink.
func deleteBridge() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: usage: nexus-cni-exec delete-bridge <ifname>\n")
		os.Exit(1)
	}
	ifName := os.Args[2]
	if !validIfName(ifName) {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: invalid interface name %q\n", ifName)
		os.Exit(1)
	}

	if err := caps.RaiseAmbient(unix.CAP_NET_ADMIN); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: %v\n", err)
		os.Exit(1)
	}

	link, err := netlink.LinkByName(ifName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return
		}
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: lookup link %s: %v\n", ifName, err)
		os.Exit(1)
	}
	if err := netlink.LinkDel(link); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: delete link %s: %v\n", ifName, err)
		os.Exit(1)
	}
}

// runDNSLink raises CAP_NET_ADMIN and runs op, which sets up or removes the link
// for host DNS. The link's name and address are fixed, so arguments are refused.
func runDNSLink(op func() error) {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: %s takes no arguments\n", os.Args[1])
		os.Exit(1)
	}
	if err := caps.RaiseAmbient(unix.CAP_NET_ADMIN); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: %v\n", err)
		os.Exit(1)
	}
	if err := op(); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-cni-exec: %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}
