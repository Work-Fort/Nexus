// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// DRBDBackend implements domain.SyncBlockBackend using the external drbdadm CLI (never linking GPL code).
type DRBDBackend struct {
	ConfigDir string
	Cmd       NFSCmdRunner
}

type drbdDefaultRunner struct{}

func (drbdDefaultRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (b *DRBDBackend) cmd() NFSCmdRunner {
	if b.Cmd != nil {
		return b.Cmd
	}
	return drbdDefaultRunner{}
}

func (b *DRBDBackend) configDir() string {
	if strings.TrimSpace(b.ConfigDir) != "" {
		return b.ConfigDir
	}
	return "/etc/drbd.d"
}

// RenderDRBDConfig renders a deterministic DRBD v9 .res configuration from res.
func RenderDRBDConfig(res domain.SyncBlockResource) (string, error) {
	if err := res.Validate(); err != nil {
		return "", err
	}
	proto := strings.ToUpper(strings.TrimSpace(res.Protocol))
	if proto == "" {
		proto = "C"
	}

	nodes := append([]domain.SyncBlockNode(nil), res.Nodes...)
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })

	var sb strings.Builder
	fmt.Fprintf(&sb, "resource %s {\n", res.Name)
	fmt.Fprintf(&sb, "  protocol %s;\n", proto)
	if res.AutoPromote {
		sb.WriteString("  options {\n    auto-promote yes;\n  }\n")
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		port := n.Port
		if port == 0 {
			port = 7789
		}
		names = append(names, n.Name)
		fmt.Fprintf(&sb, "  on %s {\n", n.Name)
		fmt.Fprintf(&sb, "    device %s;\n", n.Device)
		fmt.Fprintf(&sb, "    disk %s;\n", n.Disk)
		fmt.Fprintf(&sb, "    address %s:%d;\n", n.Address, port)
		sb.WriteString("    meta-disk internal;\n")
		sb.WriteString("  }\n")
	}
	fmt.Fprintf(&sb, "  connection-mesh {\n    hosts %s;\n  }\n", strings.Join(names, " "))
	sb.WriteString("}\n")
	return sb.String(), nil
}

// EnsureResource validates res, writes its .res config atomically, and runs `drbdadm adjust <name>`.
func (b *DRBDBackend) EnsureResource(ctx context.Context, res domain.SyncBlockResource) error {
	cfg, err := RenderDRBDConfig(res)
	if err != nil {
		return err
	}
	dir := b.configDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create drbd config dir: %w", err)
	}
	target := filepath.Join(dir, res.Name+".res")
	tmp, err := os.CreateTemp(dir, ".drbd-"+res.Name+"-")
	if err != nil {
		return fmt.Errorf("create temp drbd config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(cfg); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write drbd config: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod drbd config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close drbd config: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("install drbd config: %w", err)
	}
	cleanup = false

	out, err := b.cmd().Run(ctx, "drbdadm", "adjust", res.Name)
	if err != nil {
		return fmt.Errorf("drbdadm adjust %s: %w (%s)", res.Name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// PromotePrimary runs `drbdadm primary <name>`.
func (b *DRBDBackend) PromotePrimary(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("resource name is required: %w", domain.ErrValidation)
	}
	out, err := b.cmd().Run(ctx, "drbdadm", "primary", name)
	if err != nil {
		return fmt.Errorf("drbdadm primary %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// DemoteSecondary runs `drbdadm secondary <name>`.
func (b *DRBDBackend) DemoteSecondary(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("resource name is required: %w", domain.ErrValidation)
	}
	out, err := b.cmd().Run(ctx, "drbdadm", "secondary", name)
	if err != nil {
		return fmt.Errorf("drbdadm secondary %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Disconnect runs `drbdadm disconnect <name>`.
func (b *DRBDBackend) Disconnect(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("resource name is required: %w", domain.ErrValidation)
	}
	out, err := b.cmd().Run(ctx, "drbdadm", "disconnect", name)
	if err != nil {
		return fmt.Errorf("drbdadm disconnect %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Status runs `drbdadm status <name>` and parses local role, disk state, and peer replication status.
func (b *DRBDBackend) Status(ctx context.Context, name string) (domain.SyncBlockStatus, error) {
	if strings.TrimSpace(name) == "" {
		return domain.SyncBlockStatus{}, fmt.Errorf("resource name is required: %w", domain.ErrValidation)
	}
	out, err := b.cmd().Run(ctx, "drbdadm", "status", name)
	if err != nil {
		return domain.SyncBlockStatus{}, fmt.Errorf("drbdadm status %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return ParseDRBDStatus(name, string(out)), nil
}

// ParseDRBDStatus parses text output from `drbdadm status <name>`.
func ParseDRBDStatus(resource, raw string) domain.SyncBlockStatus {
	st := domain.SyncBlockStatus{
		Resource:   resource,
		PeerStates: make(map[string]string),
	}
	var currentPeer string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			for _, f := range fields {
				if v, ok := strings.CutPrefix(f, "role:"); ok {
					st.Role = v
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "disk:") && currentPeer == "" {
			st.DiskState = strings.TrimPrefix(trimmed, "disk:")
			continue
		}
		// Peer header lines at shallow indent contain `role:` or `connection:`.
		if indent <= 2 && len(fields) > 0 && !strings.Contains(fields[0], ":") {
			currentPeer = fields[0]
			for _, f := range fields[1:] {
				if v, ok := strings.CutPrefix(f, "connection:"); ok {
					st.PeerStates[currentPeer] = v
				}
			}
			continue
		}
		if currentPeer != "" {
			for _, f := range fields {
				if v, ok := strings.CutPrefix(f, "peer-disk:"); ok {
					if conn := st.PeerStates[currentPeer]; conn != "" {
						st.PeerStates[currentPeer] = conn + "/" + v
					} else {
						st.PeerStates[currentPeer] = v
					}
				}
			}
		}
	}

	st.InSync = st.DiskState == "UpToDate" && len(st.PeerStates) > 0
	for _, ps := range st.PeerStates {
		if !strings.Contains(ps, "UpToDate") {
			st.InSync = false
			break
		}
	}
	return st
}
