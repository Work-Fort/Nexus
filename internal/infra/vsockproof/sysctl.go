// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Sysctl file names under <proc>/sys/net/vsock.
const (
	SysctlNSMode      = "ns_mode"
	SysctlChildNSMode = "child_ns_mode"
	SysctlG2HFallback = "g2h_fallback"

	ModeLocal  = "local"
	ModeGlobal = "global"
)

// ErrUnsupported marks a kernel without vsock netns support. Callers fail
// closed on it.
var ErrUnsupported = errors.New("vsockproof: kernel lacks vsock namespace support")

// ErrRefused marks a namespace whose vsock settings are not the required
// isolated state. Callers fail closed on it.
var ErrRefused = errors.New("vsockproof: vsock namespace not isolated")

func sysctlPath(procRoot, name string) string {
	return filepath.Join(procRoot, "sys", "net", "vsock", name)
}

// ReadSysctl reads one vsock sysctl relative to procRoot ("/proc" live,
// "/proc/<pid>" or "/proc/thread-self" to see another namespace).
func ReadSysctl(procRoot, name string) (string, error) {
	b, err := os.ReadFile(sysctlPath(procRoot, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s missing", ErrUnsupported, name)
		}
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// WriteSysctl writes one vsock sysctl relative to procRoot.
func WriteSysctl(procRoot, name, value string) error {
	return os.WriteFile(sysctlPath(procRoot, name), []byte(value+"\n"), 0)
}

// HostSnapshot records the host root netns vsock sysctls so the proof can
// show they were untouched.
type HostSnapshot struct {
	NSMode      string `json:"ns_mode"`
	ChildNSMode string `json:"child_ns_mode"`
	G2HFallback string `json:"g2h_fallback"`
}

// SnapshotHost reads the three vsock sysctls of the namespace seen at
// procRoot. A missing file is ErrUnsupported.
func SnapshotHost(procRoot string) (HostSnapshot, error) {
	var s HostSnapshot
	var err error
	if s.NSMode, err = ReadSysctl(procRoot, SysctlNSMode); err != nil {
		return s, err
	}
	if s.ChildNSMode, err = ReadSysctl(procRoot, SysctlChildNSMode); err != nil {
		return s, err
	}
	if s.G2HFallback, err = ReadSysctl(procRoot, SysctlG2HFallback); err != nil {
		return s, err
	}
	return s, nil
}

// VerifyHostUnchanged fails if the host snapshot changed.
func VerifyHostUnchanged(before, after HostSnapshot) error {
	if before != after {
		return fmt.Errorf("vsockproof: host root vsock sysctls changed: before=%+v after=%+v", before, after)
	}
	return nil
}

// Preflight checks that the kernel exposes vsock netns support at all.
// It refuses (ErrUnsupported) when child_ns_mode is missing.
func Preflight(procRoot string) error {
	if _, err := os.Stat(sysctlPath(procRoot, SysctlChildNSMode)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s missing", ErrUnsupported, SysctlChildNSMode)
		}
		return err
	}
	_, err := SnapshotHost(procRoot)
	return err
}

// VerifyChildIsolated checks the state required inside child netns C:
// ns_mode == "local" and g2h_fallback == 0. Any other value, or a missing
// file, is a refusal.
func VerifyChildIsolated(childProcRoot string) error {
	mode, err := ReadSysctl(childProcRoot, SysctlNSMode)
	if err != nil {
		return err
	}
	if mode != ModeLocal {
		return fmt.Errorf("%w: ns_mode=%q, want %q", ErrRefused, mode, ModeLocal)
	}
	if _, err := ReadSysctl(childProcRoot, SysctlChildNSMode); err != nil {
		return err
	}
	g2h, err := ReadSysctl(childProcRoot, SysctlG2HFallback)
	if err != nil {
		return err
	}
	if g2h != "0" {
		return fmt.Errorf("%w: g2h_fallback=%q, want 0", ErrRefused, g2h)
	}
	return nil
}
