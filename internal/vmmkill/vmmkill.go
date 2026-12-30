// SPDX-License-Identifier: Apache-2.0

// Package vmmkill decides whether a host process is the hypervisor of a given
// Kata sandbox, so the nexus-vmm-kill helper (CAP_KILL) can force-kill the VMM
// of a wedged guest and nothing else.
package vmmkill

import (
	"bufio"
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

// vmmNames are the executable names of the hypervisors Kata runs guests with.
var vmmNames = []string{"qemu-kvm", "cloud-hypervisor", "firecracker"}

// IsVMM reports whether the executable named exe (a path) is a hypervisor
// Kata runs a guest with.
func IsVMM(exe string) bool {
	base := filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	if strings.HasPrefix(base, "qemu-system-") {
		return true
	}
	for _, n := range vmmNames {
		if base == n {
			return true
		}
	}
	return false
}

// commLen is the most bytes of a name the kernel keeps in /proc/<pid>/comm.
const commLen = 15

// isVMMComm reports whether comm (from /proc/<pid>/comm, truncated by the
// kernel to commLen bytes) is the name of a hypervisor.
func isVMMComm(comm string) bool {
	if strings.HasPrefix(comm, "qemu-system-") {
		return true
	}
	for _, n := range vmmNames {
		if len(n) > commLen {
			n = n[:commLen]
		}
		if comm == n {
			return true
		}
	}
	return false
}

// kataRunDirs are the per-sandbox directories Kata hypervisors keep their
// sockets and state in; each is followed by the sandbox id.
var kataRunDirs = []string{"/run/vc/vm/", "/run/vc/firecracker/", "/run/vc/sbs/"}

// NamesSandbox reports whether a process with these arguments serves sandbox
// id, by an explicit Kata marker:
//   - QEMU's -name sandbox-<id> (a comma-separated part of an argument is
//     sandbox-<id>, possibly as guest=sandbox-<id>);
//   - a path under a Kata run directory for this sandbox, such as
//     /run/vc/vm/<id>/ (Cloud Hypervisor and QEMU sockets) or
//     /run/vc/firecracker/<id>/;
//   - Firecracker's --id <id>.
//
// A bare id elsewhere in the arguments is not enough.
func NamesSandbox(args []string, id string) bool {
	if !ValidID(id) {
		return false
	}
	for i, a := range args {
		for _, p := range strings.Split(a, ",") {
			if p == "sandbox-"+id || strings.HasSuffix(p, "=sandbox-"+id) {
				return true
			}
		}
		for _, d := range kataRunDirs {
			marker := d + id
			for rest := a; ; {
				j := strings.Index(rest, marker)
				if j < 0 {
					break
				}
				after := rest[j+len(marker):]
				if after == "" || after[0] == '/' || after[0] == ',' {
					return true
				}
				rest = after
			}
		}
		if (a == "--id" || a == "-id") && i+1 < len(args) && args[i+1] == id {
			return true
		}
	}
	return false
}

// ErrNotVMM is returned when the process is not the sandbox's hypervisor.
var ErrNotVMM = errors.New("not the hypervisor of this sandbox")

// Check verifies, under procRoot (normally /proc), that pid is the hypervisor
// of sandbox id: it runs as root (real and effective UID 0), its comm and
// argv[0] name a hypervisor, its arguments name the sandbox (NamesSandbox) and,
// when the caller may read it, so does /proc/<pid>/exe. Without
// CAP_SYS_PTRACE the exe link of a root process is not readable (EACCES), so
// that check is skipped then. A process that no longer exists yields
// os.ErrNotExist.
func Check(procRoot string, pid int, id string) error {
	if pid <= 1 {
		return fmt.Errorf("pid %d: %w", pid, ErrNotVMM)
	}
	if !ValidID(id) {
		return fmt.Errorf("invalid sandbox id %q", id)
	}
	dir := filepath.Join(procRoot, strconv.Itoa(pid))

	uid, euid, err := uids(filepath.Join(dir, "status"))
	if err != nil {
		return err
	}
	if uid != 0 || euid != 0 {
		return fmt.Errorf("pid %d runs as uid %d/%d, not root: %w", pid, uid, euid, ErrNotVMM)
	}

	rawComm, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return err
	}
	if comm := strings.TrimSpace(string(rawComm)); !isVMMComm(comm) {
		return fmt.Errorf("pid %d is %s: %w", pid, comm, ErrNotVMM)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return fmt.Errorf("pid %d has no arguments: %w", pid, ErrNotVMM)
	}
	args := strings.Split(string(bytes.TrimRight(raw, "\x00")), "\x00")
	if !IsVMM(args[0]) {
		return fmt.Errorf("pid %d runs %s: %w", pid, filepath.Base(args[0]), ErrNotVMM)
	}
	if !NamesSandbox(args, id) {
		return fmt.Errorf("pid %d does not serve sandbox %s: %w", pid, id, ErrNotVMM)
	}

	switch exe, err := readlink(filepath.Join(dir, "exe")); {
	case err == nil:
		if !IsVMM(exe) {
			return fmt.Errorf("pid %d runs %s: %w", pid, filepath.Base(exe), ErrNotVMM)
		}
	case errors.Is(err, os.ErrPermission):
		// Not ours to read; the checks above decide.
	case errors.Is(err, os.ErrNotExist):
		// A kernel thread or a zombie has no exe; a vanished process
		// has no directory, which the reads above already reported.
		return fmt.Errorf("pid %d has no executable: %w", pid, ErrNotVMM)
	default:
		return err
	}
	return nil
}

// readlink reads a link. Tests replace it.
var readlink = os.Readlink

// uids reads the real and effective UIDs from a /proc/<pid>/status file.
func uids(path string) (uid, euid int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close() //nolint:errcheck // read-only
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "Uid:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 2 {
			break
		}
		uid, err1 := strconv.Atoi(f[0])
		euid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			break
		}
		return uid, euid, nil
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}
	return 0, 0, fmt.Errorf("%s: no Uid line", path)
}

// Pids lists the numeric entries of procRoot, the processes to scan.
func Pids(procRoot string) ([]int, error) {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, e := range ents {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 1 {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// PinFunc pins process pid (with a pidfd) so a later kill can't reach a
// process that took over its PID. It returns kill, which SIGKILLs the pinned
// process, and release; os.ErrNotExist means pid is gone.
type PinFunc func(pid int) (kill func() error, release func(), err error)

// Reclaim kills the hypervisor of sandbox id. It tries pid first; when pid is
// not the hypervisor (with Kata, a task's PID may be the shim's) or is <= 1,
// it scans procRoot for it. Each candidate is pinned before it is checked, so
// only a process that passed Check is ever signalled. It returns the PIDs it
// killed; none, without error, means no hypervisor of the sandbox is left.
func Reclaim(procRoot string, pid int, id string, pin PinFunc) ([]int, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("invalid sandbox id %q", id)
	}
	try := func(p int) (bool, error) {
		kill, release, err := pin(p)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("pin %d: %w", p, err)
		}
		defer release()
		if err := Check(procRoot, p, id); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNotVMM) {
				return false, nil
			}
			return false, err
		}
		if err := kill(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("kill %d: %w", p, err)
		}
		return true, nil
	}
	if pid > 1 {
		ok, err := try(pid)
		if err != nil {
			return nil, err
		}
		if ok {
			return []int{pid}, nil
		}
	}
	pids, err := Pids(procRoot)
	if err != nil {
		return nil, err
	}
	var killed []int
	for _, p := range pids {
		if p == pid {
			continue
		}
		ok, err := try(p)
		if err != nil {
			// One unreadable process must not stop the scan.
			continue
		}
		if ok {
			killed = append(killed, p)
		}
	}
	return killed, nil
}
