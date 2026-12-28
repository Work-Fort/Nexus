// SPDX-License-Identifier: Apache-2.0

// Package isolatedteardown independently verifies that an offline isolated Kata sandbox is
// gone. It never relies on a delete call having returned nil: it observes state itself, and
// every lookup error or missing input fails the corresponding check.
package isolatedteardown

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Names of the checks in a Report, in the order they run.
const (
	CheckContainerd = "containerd"
	CheckProcesses  = "processes"
	CheckNetNS      = "netns"
	CheckListeners  = "listeners"
	CheckScratch    = "scratch"
	CheckSysctls    = "host_vsock_sysctls"
)

// ContainerdState reports whether containerd objects still exist. A NotFound result is
// (false, nil); any other lookup failure is an error.
type ContainerdState interface {
	TaskExists(ctx context.Context, ns, id string) (bool, error)
	ContainerExists(ctx context.Context, ns, id string) (bool, error)
	SnapshotExists(ctx context.Context, snapshotter, key string) (bool, error)
}

// ListenerState counts listeners and grants still open for a sandbox generation.
type ListenerState interface {
	OpenListeners(ctx context.Context, sandboxGeneration string) (int, error)
}

// HostVsockSysctls reads the vsock sysctls of the host root netns.
type HostVsockSysctls interface {
	Read() (childNSMode, nsMode string, g2hFallback int, err error)
}

// ProcRef identifies one process instance. StartTime is field 22 of /proc/<pid>/stat.
type ProcRef struct {
	PID       int
	StartTime uint64
}

// Target is what was recorded at launch and must now be gone.
type Target struct {
	Namespace, ContainerID, Snapshotter, SnapshotKey, SandboxGeneration string

	Procs []ProcRef // shim, VMM, virtiofsd
	// Markers are identifiers (container id, netns path) that no live process may
	// still name in its command line. They let teardown verify a generation whose
	// processes were never recorded (restart, orphan, pre-start): every process is
	// scanned instead of trusting that none was created.
	Markers    []string
	NetNSPath  string // /run/nexus/netns/isolated/<gen> bind mount
	ScratchDir string
}

// Verifier observes host state through narrow ports.
type Verifier struct {
	ProcRoot      string // default /proc
	MountInfoPath string // default <ProcRoot>/self/mountinfo
	CD            ContainerdState
	Listeners     ListenerState
	Sysctls       HostVsockSysctls
}

// Check is the outcome of one check.
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// Report records every check. Verified is true only if all of them are OK.
type Report struct {
	Checks   []Check
	Verified bool
}

// Verify runs all six checks, even after one has failed.
func (v Verifier) Verify(ctx context.Context, t Target) Report {
	if v.ProcRoot == "" {
		v.ProcRoot = "/proc"
	}
	if v.MountInfoPath == "" {
		v.MountInfoPath = filepath.Join(v.ProcRoot, "self", "mountinfo")
	}
	r := Report{Verified: true}
	r.record(CheckContainerd, v.checkContainerd(ctx, t))
	r.record(CheckProcesses, v.checkProcesses(t.Procs, t.Markers))
	r.record(CheckNetNS, v.checkNetNS(t.NetNSPath))
	r.record(CheckListeners, v.checkListeners(ctx, t.SandboxGeneration))
	r.record(CheckScratch, checkAbsent(t.ScratchDir))
	r.record(CheckSysctls, v.checkSysctls())
	return r
}

// VerifyContainerGone runs only the containerd and process checks, for a container
// whose sandbox generation is unknown (so netns, listeners and scratch cannot be
// named). It never proves a sandbox teardown.
func (v Verifier) VerifyContainerGone(ctx context.Context, t Target) Report {
	if v.ProcRoot == "" {
		v.ProcRoot = "/proc"
	}
	r := Report{Verified: true}
	r.record(CheckContainerd, v.checkContainerd(ctx, t))
	r.record(CheckProcesses, v.checkProcesses(t.Procs, t.Markers))
	return r
}

func (r *Report) record(name string, err error) {
	c := Check{Name: name, OK: err == nil, Detail: "ok"}
	if err != nil {
		c.Detail = err.Error()
		r.Verified = false
	}
	r.Checks = append(r.Checks, c)
}

func (v Verifier) checkContainerd(ctx context.Context, t Target) error {
	if v.CD == nil {
		return errors.New("no containerd port")
	}
	if t.Namespace == "" || t.ContainerID == "" || t.Snapshotter == "" || t.SnapshotKey == "" {
		return errors.New("namespace, container id, snapshotter or snapshot key is empty")
	}
	var errs []error
	absent := func(what string, exists bool, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s lookup: %w", what, err))
		} else if exists {
			errs = append(errs, fmt.Errorf("%s still exists", what))
		}
	}
	exists, err := v.CD.TaskExists(ctx, t.Namespace, t.ContainerID)
	absent("task", exists, err)
	exists, err = v.CD.ContainerExists(ctx, t.Namespace, t.ContainerID)
	absent("container", exists, err)
	exists, err = v.CD.SnapshotExists(ctx, t.Snapshotter, t.SnapshotKey)
	absent("snapshot", exists, err)
	return errors.Join(errs...)
}

func (v Verifier) checkProcesses(procs []ProcRef, markers []string) error {
	var ms []string
	for _, m := range markers {
		if len(m) >= 4 { // too short a marker would match unrelated processes
			ms = append(ms, m)
		}
	}
	if len(procs) == 0 && len(ms) == 0 {
		return errors.New("no processes recorded and no markers to scan for")
	}
	// A wrong or unmounted proc root would make every process look gone.
	if _, err := os.Stat(filepath.Join(v.ProcRoot, "self")); err != nil {
		return fmt.Errorf("proc root unusable: %w", err)
	}
	var errs []error
	for _, p := range procs {
		if err := v.processGone(p); err != nil {
			errs = append(errs, fmt.Errorf("pid %d: %w", p.PID, err))
		}
	}
	if len(ms) > 0 {
		errs = append(errs, v.scanMarkers(ms))
	}
	return errors.Join(errs...)
}

// scanMarkers fails if any live process names a marker in its command line. A
// process that exits during the scan is skipped; any other read error fails closed.
func (v Verifier) scanMarkers(markers []string) error {
	ents, err := os.ReadDir(v.ProcRoot)
	if err != nil {
		return fmt.Errorf("scan processes: %w", err)
	}
	var errs []error
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(v.ProcRoot, e.Name(), "cmdline"))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				continue
			}
			errs = append(errs, fmt.Errorf("pid %d cmdline: %w", pid, err))
			continue
		}
		for _, m := range markers {
			if containsToken(string(b), m) {
				errs = append(errs, fmt.Errorf("pid %d still references %s", pid, m))
				break
			}
		}
	}
	return errors.Join(errs...)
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

func (v Verifier) processGone(p ProcRef) error {
	if p.PID <= 0 || p.StartTime == 0 {
		return errors.New("invalid process reference")
	}
	dir := filepath.Join(v.ProcRoot, strconv.Itoa(p.PID))
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		// The process may have exited between the two lookups.
		if _, lerr := os.Lstat(dir); errors.Is(lerr, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("present but unreadable: %w", err)
	}
	start, err := ParseStartTime(string(b))
	if err != nil {
		return err
	}
	if start == p.StartTime {
		return errors.New("still running")
	}
	return nil // PID reused by another process
}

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

// mountEscapes reverses the octal escaping of paths in mountinfo.
var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func (v Verifier) checkNetNS(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("netns path is empty or not absolute")
	}
	b, err := os.ReadFile(v.MountInfoPath)
	if err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return errors.New("mountinfo is empty")
	}
	want := filepath.Clean(path)
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			return errors.New("malformed mountinfo line")
		}
		if mountEscapes.Replace(f[4]) == want {
			return errors.New("netns is still mounted")
		}
	}
	return checkAbsent(path)
}

func checkAbsent(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("path is empty or not absolute")
	}
	_, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	return errors.New("path still exists")
}

func (v Verifier) checkListeners(ctx context.Context, gen string) error {
	if v.Listeners == nil {
		return errors.New("no listener port")
	}
	if gen == "" {
		return errors.New("sandbox generation is empty")
	}
	n, err := v.Listeners.OpenListeners(ctx, gen)
	if err != nil {
		return fmt.Errorf("listener lookup: %w", err)
	}
	if n != 0 {
		return fmt.Errorf("%d listeners still open", n)
	}
	return nil
}

func (v Verifier) checkSysctls() error {
	if v.Sysctls == nil {
		return errors.New("no sysctl port")
	}
	child, mode, g2h, err := v.Sysctls.Read()
	if err != nil {
		return fmt.Errorf("sysctl read: %w", err)
	}
	if child != "global" || mode != "global" || g2h != 1 {
		return fmt.Errorf("host sysctls drifted: child_ns_mode=%q ns_mode=%q g2h_fallback=%d", child, mode, g2h)
	}
	return nil
}
