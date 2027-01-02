// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const (
	defaultDiagnosticLines = 100
	maxDiagnosticLines     = 2000
)

var safeUnitRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,96}$`)

// LogReader retrieves daemon and kernel diagnostic log lines without requiring SSH.
type LogReader interface {
	DaemonLogs(ctx context.Context, unit string, lines int) ([]string, error)
	KernelLogs(ctx context.Context, priority string, lines int) ([]string, error)
}

// NodeLogsResult contains recent daemon service and kernel log lines for a cluster node.
type NodeLogsResult struct {
	Node     string   `json:"node"`
	Source   string   `json:"source"`
	Unit     string   `json:"unit,omitempty"`
	Lines    int      `json:"lines"`
	Daemon   []string `json:"daemon,omitempty"`
	Kernel   []string `json:"kernel,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// FilesystemTelemetry describes disk/tmpfs capacity on one host path.
type FilesystemTelemetry struct {
	Name     string  `json:"name"`
	Path     string  `json:"path"`
	FSType   string  `json:"fstype"`
	TotalGiB float64 `json:"total_gib"`
	FreeGiB  float64 `json:"free_gib"`
	AvailGiB float64 `json:"avail_gib"`
	UsedPct  float64 `json:"used_pct"`
}

// MemoryTelemetry reports host RAM and swap statistics from /proc/meminfo.
type MemoryTelemetry struct {
	TotalGiB     float64 `json:"total_gib"`
	AvailableGiB float64 `json:"available_gib"`
	UsedGiB      float64 `json:"used_gib"`
	SwapTotalGiB float64 `json:"swap_total_gib"`
	SwapFreeGiB  float64 `json:"swap_free_gib"`
}

// HostTelemetry summarizes live host memory, load average, uptime, and filesystem usage.
type HostTelemetry struct {
	Node          string                `json:"node"`
	Timestamp     time.Time             `json:"timestamp"`
	UptimeSeconds float64               `json:"uptime_seconds"`
	LoadAvg       [3]float64            `json:"load_avg"`
	Memory        MemoryTelemetry       `json:"memory"`
	Filesystems   []FilesystemTelemetry `json:"filesystems"`
}

type execLogReader struct{}

func (execLogReader) DaemonLogs(ctx context.Context, unit string, lines int) ([]string, error) {
	if !safeUnitRE.MatchString(unit) {
		return nil, fmt.Errorf("invalid systemd unit %q: %w", unit, rootdomain.ErrValidation)
	}
	cmd := exec.CommandContext(ctx, "journalctl", "--user", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager", "--output=short-iso")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Fall back to system journal if user journal returns error (e.g., system-wide unit).
		sysCmd := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager", "--output=short-iso")
		if sysOut, sysErr := sysCmd.CombinedOutput(); sysErr == nil {
			return splitLogLines(string(sysOut)), nil
		}
		return nil, fmt.Errorf("journalctl -u %s: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	return splitLogLines(string(out)), nil
}

func (execLogReader) KernelLogs(ctx context.Context, priority string, lines int) ([]string, error) {
	prio, levels, err := normalizeLogPriority(priority)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "journalctl", "-k", "-p", prio, "-n", strconv.Itoa(lines), "--no-pager", "--output=short-iso")
	out, jErr := cmd.CombinedOutput()
	if jErr == nil {
		return splitLogLines(string(out)), nil
	}
	dmesgCmd := exec.CommandContext(ctx, "dmesg", "-T", "--level="+levels)
	dOut, dErr := dmesgCmd.CombinedOutput()
	if dErr != nil {
		return nil, fmt.Errorf("journalctl -k (%v) and dmesg (%v) failed", jErr, dErr)
	}
	all := splitLogLines(string(dOut))
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return all, nil
}

func normalizeLogPriority(raw string) (journalPrio, dmesgLevels string, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "warning", "warn":
		return "warning", "emerg,alert,crit,err,warn", nil
	case "err", "error":
		return "err", "emerg,alert,crit,err", nil
	case "crit":
		return "crit", "emerg,alert,crit", nil
	case "notice":
		return "notice", "emerg,alert,crit,err,warn,notice", nil
	case "info":
		return "info", "emerg,alert,crit,err,warn,notice,info", nil
	case "debug":
		return "debug", "emerg,alert,crit,err,warn,notice,info,debug", nil
	default:
		return "", "", fmt.Errorf("unsupported priority %q (expected warning, err, crit, notice, info, debug): %w", raw, rootdomain.ErrValidation)
	}
}

func splitLogLines(s string) []string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return []string{}
	}
	lines := strings.Split(trimmed, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// NodeLogs fetches recent daemon service logs and/or kernel logs locally on this node.
func (s *Service) NodeLogs(ctx context.Context, source, unit, priority string, lines int) (NodeLogsResult, error) {
	src := strings.ToLower(strings.TrimSpace(source))
	if src == "" {
		src = "all"
	}
	switch src {
	case "daemon", "kernel", "all":
	default:
		return NodeLogsResult{}, fmt.Errorf("invalid log source %q (expected daemon, kernel, or all): %w", source, rootdomain.ErrValidation)
	}
	if lines <= 0 {
		lines = defaultDiagnosticLines
	}
	if lines > maxDiagnosticLines {
		lines = maxDiagnosticLines
	}
	u := strings.TrimSpace(unit)
	if u == "" && s.nodeCtrl != nil {
		u = strings.TrimSpace(s.nodeCtrl.serviceUnit)
	}
	if u == "" {
		u = "nexus.service"
	}
	if !safeUnitRE.MatchString(u) {
		return NodeLogsResult{}, fmt.Errorf("invalid unit name %q: %w", u, rootdomain.ErrValidation)
	}
	if _, _, err := normalizeLogPriority(priority); err != nil {
		return NodeLogsResult{}, err
	}

	var reader LogReader = execLogReader{}
	nodeName := s.cfg.MachineName
	if s.nodeCtrl != nil {
		s.nodeCtrl.mu.RLock()
		if s.nodeCtrl.logReader != nil {
			reader = s.nodeCtrl.logReader
		}
		if s.nodeCtrl.nodeName != "" {
			nodeName = s.nodeCtrl.nodeName
		}
		s.nodeCtrl.mu.RUnlock()
	}

	res := NodeLogsResult{
		Node:   nodeName,
		Source: src,
		Unit:   u,
		Lines:  lines,
	}
	if src == "daemon" || src == "all" {
		dl, err := reader.DaemonLogs(ctx, u, lines)
		if err != nil {
			res.Warnings = append(res.Warnings, "daemon logs: "+err.Error())
		} else {
			res.Daemon = dl
		}
	}
	if src == "kernel" || src == "all" {
		kl, err := reader.KernelLogs(ctx, priority, lines)
		if err != nil {
			res.Warnings = append(res.Warnings, "kernel logs: "+err.Error())
		} else {
			res.Kernel = kl
		}
	}
	return res, nil
}

// HostTelemetry collects current memory, uptime, load average, and key filesystem usage.
func (s *Service) HostTelemetry(_ context.Context) HostTelemetry {
	nodeName := s.cfg.MachineName
	var extraPaths []struct{ name, path string }
	if s.nodeCtrl != nil {
		s.nodeCtrl.mu.RLock()
		if s.nodeCtrl.nodeName != "" {
			nodeName = s.nodeCtrl.nodeName
		}
		if s.nodeCtrl.bundles != nil && s.nodeCtrl.bundles.Root() != "" {
			extraPaths = append(extraPaths, struct{ name, path string }{"bundles", s.nodeCtrl.bundles.Root()})
		}
		extraPaths = append(extraPaths, s.nodeCtrl.diagPaths...)
		s.nodeCtrl.mu.RUnlock()
	}

	if s.cfg.ResultsRoot != "" && s.runner.builds.results == nil {
		extraPaths = append(extraPaths, struct{ name, path string }{"results_root", s.cfg.ResultsRoot})
	}
	if s.policy() != nil {
		if s.policy().Builds != nil && s.policy().Builds.WorkspaceRoot != "" {
			extraPaths = append(extraPaths, struct{ name, path string }{"workspace_root", s.policy().Builds.WorkspaceRoot})
		}
		for _, v := range s.policy().Disk.Volumes {
			if v.Path != "" {
				extraPaths = append(extraPaths, struct{ name, path string }{v.Name, v.Path})
			}
		}
	}
	extraPaths = append(extraPaths,
		struct{ name, path string }{"tmp", "/tmp"},
		struct{ name, path string }{"shm", "/dev/shm"},
	)

	seenPaths := map[string]bool{}
	var fsList []FilesystemTelemetry
	for _, entry := range extraPaths {
		p := filepath.Clean(entry.path)
		if p == "" || seenPaths[p] {
			continue
		}
		seenPaths[p] = true
		if st, ok := statFilesystem(entry.name, p); ok {
			fsList = append(fsList, st)
		}
	}

	return HostTelemetry{
		Node:          nodeName,
		Timestamp:     time.Now().UTC(),
		UptimeSeconds: readProcUptime(),
		LoadAvg:       readProcLoadAvg(),
		Memory:        readProcMemory(),
		Filesystems:   fsList,
	}
}

func readProcUptime() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

func readProcLoadAvg() [3]float64 {
	var out [3]float64
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return out
	}
	fields := strings.Fields(string(b))
	for i := 0; i < 3 && i < len(fields); i++ {
		out[i], _ = strconv.ParseFloat(fields[i], 64)
	}
	return out
}

func readProcMemory() MemoryTelemetry {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return MemoryTelemetry{}
	}
	valsKiB := map[string]float64{}
	for _, line := range strings.Split(string(b), "\n") {
		k, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err == nil {
			valsKiB[k] = v
		}
	}
	const toGiB = 1024.0 * 1024.0
	total := valsKiB["MemTotal"] / toGiB
	avail := valsKiB["MemAvailable"] / toGiB
	used := total - avail
	if used < 0 {
		used = 0
	}
	return MemoryTelemetry{
		TotalGiB:     round2(total),
		AvailableGiB: round2(avail),
		UsedGiB:      round2(used),
		SwapTotalGiB: round2(valsKiB["SwapTotal"] / toGiB),
		SwapFreeGiB:  round2(valsKiB["SwapFree"] / toGiB),
	}
}

func statFilesystem(name, path string) (FilesystemTelemetry, bool) {
	target := path
	if _, err := os.Stat(target); err != nil {
		target = filepath.Dir(target)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return FilesystemTelemetry{}, false
	}
	bsize := float64(st.Bsize)
	total := float64(st.Blocks) * bsize
	free := float64(st.Bfree) * bsize
	avail := float64(st.Bavail) * bsize
	const giB = 1024.0 * 1024.0 * 1024.0
	usedPct := 0.0
	if total > 0 {
		usedPct = round2(((total - free) / total) * 100.0)
	}
	return FilesystemTelemetry{
		Name:     name,
		Path:     path,
		FSType:   fsTypeName(int64(st.Type)),
		TotalGiB: round2(total / giB),
		FreeGiB:  round2(free / giB),
		AvailGiB: round2(avail / giB),
		UsedPct:  usedPct,
	}, true
}

func fsTypeName(magic int64) string {
	switch magic {
	case 0x01021994:
		return "tmpfs"
	case 0x9123683e:
		return "btrfs"
	case 0xef53:
		return "ext4"
	case 0x58465342:
		return "xfs"
	case 0x6969:
		return "nfs"
	case 0x794c7630:
		return "overlayfs"
	default:
		return fmt.Sprintf("0x%x", uint64(magic))
	}
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100.0
}
