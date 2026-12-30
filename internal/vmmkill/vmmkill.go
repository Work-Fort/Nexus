// SPDX-License-Identifier: Apache-2.0

// Package vmmkill decides whether a host process is the hypervisor of a given
// Kata sandbox, so the nexus-vmm-kill helper (CAP_KILL) can force-kill the VMM
// of a wedged guest and nothing else.
package vmmkill

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// validID matches the container IDs Nexus gives its VMs.
var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ValidID reports whether id may name a sandbox.
func ValidID(id string) bool { return validID.MatchString(id) }

// IsVMM reports whether the executable named exe (a path) is a hypervisor
// Kata runs a guest with.
func IsVMM(exe string) bool {
	base := filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	switch {
	case strings.HasPrefix(base, "qemu-system-"), base == "qemu-kvm":
		return true
	case base == "cloud-hypervisor", base == "firecracker":
		return true
	}
	return false
}

// NamesSandbox reports whether a process with these arguments serves sandbox
// id: one argument, split at ',', '=', ':' and '/', has a part that is id or
// "sandbox-"+id. That covers QEMU's -name sandbox-<id> and the /run/vc/vm/<id>/
// socket paths of every Kata hypervisor.
func NamesSandbox(args []string, id string) bool {
	if !ValidID(id) {
		return false
	}
	for _, a := range args {
		for _, p := range strings.FieldsFunc(a, func(r rune) bool {
			return r == ',' || r == '=' || r == ':' || r == '/'
		}) {
			if p == id || p == "sandbox-"+id {
				return true
			}
		}
	}
	return false
}

// ErrNotVMM is returned when the process is not the sandbox's hypervisor.
var ErrNotVMM = errors.New("not the hypervisor of this sandbox")

// Check verifies, under procRoot (normally /proc), that pid is the hypervisor
// of sandbox id. A process that no longer exists yields os.ErrNotExist.
func Check(procRoot string, pid int, id string) error {
	if pid <= 1 {
		return fmt.Errorf("pid %d: %w", pid, ErrNotVMM)
	}
	if !ValidID(id) {
		return fmt.Errorf("invalid sandbox id %q", id)
	}
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil {
		return err
	}
	if !IsVMM(exe) {
		return fmt.Errorf("pid %d runs %s: %w", pid, filepath.Base(exe), ErrNotVMM)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return err
	}
	args := strings.Split(string(bytes.TrimRight(raw, "\x00")), "\x00")
	if !NamesSandbox(args, id) {
		return fmt.Errorf("pid %d does not serve sandbox %s: %w", pid, id, ErrNotVMM)
	}
	return nil
}
