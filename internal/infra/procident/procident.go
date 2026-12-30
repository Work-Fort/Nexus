// SPDX-License-Identifier: Apache-2.0

// Package procident identifies exact process instances through a proc tree. A PID alone names
// whatever process holds it now; a PID with its start time names one process for good. It reads
// only files every user may read, so it needs no capability.
package procident

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// ProcRef identifies one process instance. StartTime is field 22 of /proc/<pid>/stat.
type ProcRef struct {
	PID       int    `json:"pid"`
	StartTime uint64 `json:"start_time"`
}

// Valid reports whether r names an exact instance of an ordinary process.
func (r ProcRef) Valid() bool { return r.PID > 1 && r.StartTime != 0 }

// ErrIdentity marks a missing, changed or ambiguous process identity. Callers fail closed on it.
var ErrIdentity = errors.New("process identity not proven")

// ParseStartTime returns field 22 (starttime) of a /proc/<pid>/stat line. The comm field may
// contain spaces and parentheses, so fields are counted after the last ')'.
func ParseStartTime(stat string) (uint64, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("malformed stat: no comm field")
	}
	f := strings.Fields(stat[i+1:])
	const idx = 22 - 3 // f[0] is field 3
	if len(f) <= idx {
		return 0, errors.New("malformed stat: too few fields")
	}
	n, err := strconv.ParseUint(f[idx], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("malformed stat start time: %w", err)
	}
	return n, nil
}

// StartTime reads the start time of pid.
func StartTime(procRoot string, pid int) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	return ParseStartTime(string(b))
}

// Observe returns the exact instance now holding pid.
func Observe(procRoot string, pid int) (ProcRef, error) {
	st, err := StartTime(procRoot, pid)
	if err != nil {
		return ProcRef{}, fmt.Errorf("%w: pid %d: %w", ErrIdentity, pid, err)
	}
	r := ProcRef{PID: pid, StartTime: st}
	if !r.Valid() {
		return ProcRef{}, fmt.Errorf("%w: pid %d start time %d", ErrIdentity, pid, st)
	}
	return r, nil
}

// Gone returns nil only if the instance p no longer exists; a PID reused by another process
// counts as gone.
func Gone(procRoot string, p ProcRef) error {
	if p.PID <= 0 || p.StartTime == 0 {
		return errors.New("invalid process reference")
	}
	dir := filepath.Join(procRoot, strconv.Itoa(p.PID))
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	start, err := StartTime(procRoot, p.PID)
	if err != nil {
		// The process may have exited between the two lookups.
		if _, lerr := os.Lstat(dir); errors.Is(lerr, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("present but unreadable: %w", err)
	}
	if start == p.StartTime {
		return errors.New("still running")
	}
	return nil
}

// eachCmdline calls fn with the command line of every live process. A process that exits during
// the scan is skipped; any other read error is returned with the rest of the scan done.
func eachCmdline(procRoot string, fn func(pid int, cmdline string)) error {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return fmt.Errorf("scan processes: %w", err)
	}
	var errs []error
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "cmdline"))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ESRCH) {
				errs = append(errs, fmt.Errorf("pid %d cmdline: %w", pid, err))
			}
			continue
		}
		fn(pid, string(b))
	}
	return errors.Join(errs...)
}

// ScanMarkers fails if any live process names a marker in its command line, or if any command
// line cannot be read.
func ScanMarkers(procRoot string, markers []string) error {
	var errs []error
	err := eachCmdline(procRoot, func(pid int, cmdline string) {
		for _, m := range markers {
			if containsToken(cmdline, m) {
				errs = append(errs, fmt.Errorf("pid %d still references %s", pid, m))
				break
			}
		}
	})
	return errors.Join(append(errs, err)...)
}

func idByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// containsToken reports whether m occurs in s not directly followed by an identifier
// byte, so nexus-iso-g-1 does not match nexus-iso-g-10. Prefixes are allowed (Kata
// names the VM sandbox-<id>); a prefix collision can only fail closed.
func containsToken(s, m string) bool {
	for off := 0; ; {
		i := strings.Index(s[off:], m)
		if i < 0 {
			return false
		}
		i += off
		j := i + len(m)
		if j == len(s) || !idByte(s[j]) {
			return true
		}
		off = i + 1
	}
}

// FindShims returns the pids whose command line is that of a containerd shim serving container
// id in namespace ns: it carries both flags with exactly these values.
func FindShims(procRoot, ns, id string) ([]int, error) {
	if ns == "" || id == "" {
		return nil, errors.New("find shim: namespace or container id is empty")
	}
	var out []int
	err := eachCmdline(procRoot, func(pid int, cmdline string) {
		args := strings.Split(strings.TrimSuffix(cmdline, "\x00"), "\x00")
		if len(args) > 1 && slices.Equal(flagValues(args[1:], "namespace"), []string{ns}) &&
			slices.Equal(flagValues(args[1:], "id"), []string{id}) {
			out = append(out, pid)
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// flagValues returns every value given to the flag -name (also --name and -name=value).
func flagValues(args []string, name string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if len(args[i]) < 2 || args[i][0] != '-' {
			continue
		}
		key, val, eq := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if key != name {
			continue
		}
		if !eq {
			if i+1 >= len(args) {
				continue
			}
			i++
			val = args[i]
		}
		out = append(out, val)
	}
	return out
}
