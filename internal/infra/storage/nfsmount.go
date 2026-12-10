// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/moby/sys/mountinfo"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// CmdRunner runs mount/umount system commands.
type NFSCmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type osNFSCmdRunner struct{}

func (osNFSCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// NFSManager reconciles NFSv4 (RDMA and TCP) mounts using github.com/moby/sys/mountinfo.
type NFSManager struct {
	Cmd          NFSCmdRunner
	MountInfoFn  func() ([]*mountinfo.Info, error)
	MkdirAllFn   func(path string, perm os.FileMode) error
	RDMAHealthFn func(ctx context.Context) bool
	RDMAMon      domain.RDMAMonitor
}

func (m *NFSManager) cmd() NFSCmdRunner {
	if m.Cmd != nil {
		return m.Cmd
	}
	return osNFSCmdRunner{}
}

func (m *NFSManager) mountInfo() ([]*mountinfo.Info, error) {
	if m.MountInfoFn != nil {
		return m.MountInfoFn()
	}
	return mountinfo.GetMounts(nil)
}

func (m *NFSManager) mkdirAll(path string) error {
	if m.MkdirAllFn != nil {
		return m.MkdirAllFn(path, 0o755)
	}
	return os.MkdirAll(path, 0o755)
}

func (m *NFSManager) rdmaHealthy(ctx context.Context, ibdev string) bool {
	if m.RDMAHealthFn != nil {
		return m.RDMAHealthFn(ctx)
	}
	if _, err := os.Stat("/sys/module/xprtrdma"); err != nil {
		return false
	}
	if m.RDMAMon == nil {
		return true
	}
	ports, err := m.RDMAMon.ProbePorts(ctx)
	if err != nil {
		return false
	}
	for _, p := range ports {
		if !strings.EqualFold(p.State, "PORT_ACTIVE") {
			continue
		}
		if ibdev == "" || p.IBDev == ibdev {
			return true
		}
	}
	return false
}

func findMount(mounts []*mountinfo.Info, target string) (*mountinfo.Info, bool) {
	cleanTarget := filepath.Clean(target)
	for _, mi := range mounts {
		if mi != nil && filepath.Clean(mi.Mountpoint) == cleanTarget {
			return mi, true
		}
	}
	return nil, false
}

func detectActiveTransport(mi *mountinfo.Info) string {
	joined := mi.Options + "," + mi.VFSOptions
	if strings.Contains(joined, "proto=rdma") {
		return "rdma"
	}
	if strings.Contains(joined, "proto=tcp") {
		return "tcp"
	}
	return ""
}

// EnsureMounted verifies via mountinfo whether spec.MountPoint is already mounted and mounts it
// with NFSv4.2 over RDMA or TCP when absent.
func (m *NFSManager) EnsureMounted(ctx context.Context, spec domain.NFSMountSpec) (domain.NFSMountStatus, error) {
	if err := spec.Validate(); err != nil {
		return domain.NFSMountStatus{Name: spec.Name, MountPoint: spec.MountPoint, Error: err.Error()}, err
	}

	mounts, err := m.mountInfo()
	if err != nil {
		return domain.NFSMountStatus{Name: spec.Name, MountPoint: spec.MountPoint, Error: err.Error()}, fmt.Errorf("read mountinfo: %w", err)
	}
	if existing, ok := findMount(mounts, spec.MountPoint); ok && strings.HasPrefix(existing.FSType, "nfs") {
		tr := detectActiveTransport(existing)
		return domain.NFSMountStatus{
			Name:            spec.Name,
			MountPoint:      spec.MountPoint,
			Mounted:         true,
			ActiveTransport: tr,
			Source:          existing.Source,
			Options:         strings.Trim(existing.Options+","+existing.VFSOptions, ","),
		}, nil
	}

	proto, _, opts, err := domain.SelectNFSTransport(spec, m.rdmaHealthy(ctx, spec.RDMAIBDev))
	if err != nil {
		return domain.NFSMountStatus{Name: spec.Name, MountPoint: spec.MountPoint, Error: err.Error()}, err
	}
	if err := m.mkdirAll(spec.MountPoint); err != nil {
		return domain.NFSMountStatus{Name: spec.Name, MountPoint: spec.MountPoint, Error: err.Error()}, err
	}

	src := fmt.Sprintf("%s:%s", spec.Server, spec.ExportPath)
	out, err := m.cmd().Run(ctx, "mount", "-t", "nfs4", "-o", opts, src, spec.MountPoint)
	if err != nil {
		msg := fmt.Errorf("mount %s at %s (%s): %w: %s", src, spec.MountPoint, proto, err, strings.TrimSpace(string(out)))
		return domain.NFSMountStatus{Name: spec.Name, MountPoint: spec.MountPoint, ActiveTransport: proto, Source: src, Options: opts, Error: msg.Error()}, msg
	}
	return domain.NFSMountStatus{
		Name:            spec.Name,
		MountPoint:      spec.MountPoint,
		Mounted:         true,
		ActiveTransport: proto,
		Source:          src,
		Options:         opts,
	}, nil
}

// Unmount removes an active mount at mountPoint (idempotent when not currently mounted).
func (m *NFSManager) Unmount(ctx context.Context, mountPoint string, lazy bool) error {
	cleanTarget := filepath.Clean(mountPoint)
	if !filepath.IsAbs(cleanTarget) {
		return fmt.Errorf("mount_point %q must be absolute: %w", mountPoint, domain.ErrValidation)
	}
	mounts, err := m.mountInfo()
	if err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}
	if _, ok := findMount(mounts, cleanTarget); !ok {
		return nil
	}
	args := []string{}
	if lazy {
		args = append(args, "-l")
	}
	args = append(args, cleanTarget)
	if out, err := m.cmd().Run(ctx, "umount", args...); err != nil {
		return fmt.Errorf("umount %s: %w: %s", cleanTarget, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UnmountAll cleanly unmounts all configured NFS mounts (e.g. before transient node undock/drain).
func (m *NFSManager) UnmountAll(ctx context.Context, specs []domain.NFSMountSpec, lazy bool) error {
	var errs []error
	for _, s := range specs {
		if err := m.Unmount(ctx, s.MountPoint, lazy); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Status reports live mount status across specs using mountinfo.
func (m *NFSManager) Status(_ context.Context, specs []domain.NFSMountSpec) ([]domain.NFSMountStatus, error) {
	mounts, err := m.mountInfo()
	if err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	out := make([]domain.NFSMountStatus, 0, len(specs))
	for _, spec := range specs {
		st := domain.NFSMountStatus{
			Name:       spec.Name,
			MountPoint: spec.MountPoint,
			Source:     spec.Server + ":" + spec.ExportPath,
		}
		if existing, ok := findMount(mounts, spec.MountPoint); ok && strings.HasPrefix(existing.FSType, "nfs") {
			st.Mounted = true
			st.ActiveTransport = detectActiveTransport(existing)
			st.Source = existing.Source
			st.Options = strings.Trim(existing.Options+","+existing.VFSOptions, ",")
		}
		out = append(out, st)
	}
	return out, nil
}

// RenderNFSExportLine builds an `/etc/exports` NFSv4 export line for exportPath.
func RenderNFSExportLine(exportPath string, allowedCIDRs []string, readOnly bool) string {
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	if len(allowedCIDRs) == 0 {
		allowedCIDRs = []string{"*"}
	}
	opts := fmt.Sprintf("(%s,sync,no_subtree_check,insecure)", mode)
	parts := make([]string, 0, len(allowedCIDRs)+1)
	parts = append(parts, filepath.Clean(exportPath))
	for _, cidr := range allowedCIDRs {
		parts = append(parts, strings.TrimSpace(cidr)+opts)
	}
	return strings.Join(parts, " ") + "\n"
}
