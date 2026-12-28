// SPDX-License-Identifier: Apache-2.0

package isolatedverify

import (
	"fmt"
	"slices"
	"strings"
)

// GuestReport is the parsed form of the isolated gate's report (isogate.Report).
type GuestReport struct {
	KernelVersion string   // release from /proc/version, e.g. "6.12.1"
	Interfaces    []string // names in /sys/class/net
	IPv4Routes    []string // raw non-header lines of /proc/net/route
	IPv6Routes    []string // raw lines of /proc/net/ipv6_route
}

const (
	secVersion = "/proc/version"
	secIfaces  = "/sys/class/net"
	secRoute4  = "/proc/net/route"
	secRoute6  = "/proc/net/ipv6_route"
)

// ParseGuestReport parses a gate report. Any "!error" line, and any missing,
// duplicate or unknown section, is an error wrapping ErrGuestNetwork.
func ParseGuestReport(s string) (GuestReport, error) {
	var r GuestReport
	bad := func(format string, a ...any) (GuestReport, error) {
		return GuestReport{}, fmt.Errorf("%w: guest report: "+format, append([]any{ErrGuestNetwork}, a...)...)
	}
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(s, "\n") {
		if name, ok := strings.CutPrefix(line, "== "); ok {
			if !slices.Contains([]string{secVersion, secIfaces, secRoute4, secRoute6}, name) {
				return bad("unknown section")
			}
			if _, dup := sections[name]; dup {
				return bad("duplicate section %s", name)
			}
			cur, sections[name] = name, nil
			continue
		}
		if strings.HasPrefix(line, "!error") {
			return bad("guest could not read %q", cur)
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if cur == "" {
			return bad("content before the first section")
		}
		sections[cur] = append(sections[cur], line)
	}
	for _, name := range []string{secVersion, secIfaces, secRoute4, secRoute6} {
		if _, ok := sections[name]; !ok {
			return bad("missing section %s", name)
		}
	}
	v := sections[secVersion]
	if len(v) != 1 || !strings.HasPrefix(v[0], linuxVersion) {
		return bad("malformed %s", secVersion)
	}
	r.KernelVersion = kernelRelease(v[0])
	for _, l := range sections[secIfaces] {
		r.Interfaces = append(r.Interfaces, strings.TrimSpace(l))
	}
	for _, l := range sections[secRoute4] {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "Iface" {
			continue
		}
		r.IPv4Routes = append(r.IPv4Routes, l)
	}
	r.IPv6Routes = sections[secRoute6]
	return r, nil
}

const linuxVersion = "Linux version "

// kernelRelease reduces a /proc/version line to its release, and returns a
// bare release unchanged, so that both forms compare equal.
func kernelRelease(s string) string {
	f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(s), linuxVersion))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// VerifyGuestReport fails closed unless the guest has only loopback, no route
// on another device, and a kernel release distinct from the host's.
// hostKernel is a release or a whole /proc/version line.
func VerifyGuestReport(r GuestReport, hostKernel string) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrGuestNetwork, why) }
	if !slices.Equal(r.Interfaces, []string{"lo"}) {
		return refuse(fmt.Sprintf("interfaces %q, want only lo", r.Interfaces))
	}
	for _, l := range r.IPv4Routes {
		f := strings.Fields(l)
		if len(f) == 0 || (f[0] != "lo" && f[0] != "Iface") {
			return refuse("IPv4 route on a non-loopback device")
		}
	}
	for _, l := range r.IPv6Routes {
		f := strings.Fields(l)
		if len(f) == 0 || f[len(f)-1] != "lo" {
			return refuse("IPv6 route on a non-loopback device")
		}
	}
	guest, host := kernelRelease(r.KernelVersion), kernelRelease(hostKernel)
	if guest == "" || host == "" {
		return refuse("unknown guest or host kernel")
	}
	if guest == host {
		return refuse("guest kernel is not distinct from the host kernel")
	}
	return nil
}
