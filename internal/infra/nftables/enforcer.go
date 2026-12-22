// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"sync"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// HelperEnforcer implements domain.FirewallEnforcer by invoking the privileged nexus-nft helper binary.
// It also implements domain.RemoteDeviceFirewall: the helper replaces the whole
// table on every apply, so the enforcer remembers the last network sync and the
// live device forwards and applies them together.
type HelperEnforcer struct {
	helperBin string
	run       func(ctx context.Context, payload []byte) error

	mu       sync.Mutex
	networks []NetworkPolicy
	vpn      []string
	forwards map[string]domain.RemoteDeviceForward
	metadata []string
	cgroups  []string

	status     func(ctx context.Context) ([]byte, error)
	statCgroup func(rel string) (uint64, error)
	selfCgroup func() (string, error)
}

var _ domain.RemoteDeviceFirewall = (*HelperEnforcer)(nil)

// EnforcerOption adjusts a HelperEnforcer; tests use them to replace the
// helper call and the cgroup lookups.
type EnforcerOption func(*HelperEnforcer)

// WithApply replaces the nexus-nft helper call with run, which receives the
// JSON PolicySpec of every apply.
func WithApply(run func(ctx context.Context, payload []byte) error) EnforcerOption {
	return func(e *HelperEnforcer) { e.run = run }
}

// WithStatus replaces the helper's metadata-status call (a JSON list of the
// metadata addresses the live table drops).
func WithStatus(status func(ctx context.Context) ([]byte, error)) EnforcerOption {
	return func(e *HelperEnforcer) { e.status = status }
}

// WithCgroupLookups replaces the cgroup ID lookup and the daemon's own cgroup.
func WithCgroupLookups(stat func(rel string) (uint64, error), self func() (string, error)) EnforcerOption {
	return func(e *HelperEnforcer) {
		if stat != nil {
			e.statCgroup = stat
		}
		if self != nil {
			e.selfCgroup = self
		}
	}
}

// NewHelperEnforcer returns a FirewallEnforcer backed by helperBin.
func NewHelperEnforcer(helperBin string, opts ...EnforcerOption) *HelperEnforcer {
	e := &HelperEnforcer{helperBin: helperBin, forwards: make(map[string]domain.RemoteDeviceForward)}
	e.run = e.runHelper
	e.status = e.runStatus
	e.statCgroup = statCgroupID
	e.selfCgroup = readSelfCgroup
	for _, o := range opts {
		o(e)
	}
	return e
}

// Reapply applies the remembered table again (networks, forwards and the
// metadata block), re-resolving cgroup IDs: the health monitor calls it when the
// live table lost the metadata block (an nft flush, a recreated slice).
func (e *HelperEnforcer) Reapply(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.applyLocked(ctx)
}

func (e *HelperEnforcer) runHelper(ctx context.Context, payload []byte) error {
	cmd := exec.CommandContext(ctx, e.helperBin, "apply")
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nexus-nft apply: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (e *HelperEnforcer) runStatus(ctx context.Context) ([]byte, error) {
	cmd := exec.CommandContext(ctx, e.helperBin, "metadata-status")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nexus-nft metadata-status: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

// LiveMetadataBlock returns the metadata addresses the live kernel table drops
// (read through the helper), so an nft flush or a foreign table swap shows.
func (e *HelperEnforcer) LiveMetadataBlock(ctx context.Context) ([]string, error) {
	if e.helperBin == "" {
		return nil, fmt.Errorf("live metadata block needs the nexus-nft helper: %w", domain.ErrValidation)
	}
	out, err := e.status(ctx)
	if err != nil {
		return nil, err
	}
	var addrs []string
	if err := json.Unmarshal(out, &addrs); err != nil {
		return nil, fmt.Errorf("parse nexus-nft metadata-status: %w", err)
	}
	return addrs, nil
}

// EnsureMetadataBlock re-applies the table when the live table lacks any of the
// remembered metadata addresses. It reports whether it re-applied; with no
// block set it does nothing.
func (e *HelperEnforcer) EnsureMetadataBlock(ctx context.Context) (bool, error) {
	e.mu.Lock()
	wanted := append([]string(nil), e.metadata...)
	e.mu.Unlock()
	if len(wanted) == 0 {
		return false, nil
	}
	live, err := e.LiveMetadataBlock(ctx)
	if err == nil && domain.CheckMetadataBlockInstalled(wanted, live).Status == domain.MetadataCheckOK {
		return false, nil
	}
	if rerr := e.Reapply(ctx); rerr != nil {
		return true, rerr
	}
	return true, nil
}

// applyLocked applies the remembered networks and forwards; e.mu is held.
func (e *HelperEnforcer) applyLocked(ctx context.Context) error {
	spec := PolicySpec{
		Networks:      append([]NetworkPolicy{}, e.networks...),
		VPNInterfaces: append([]string(nil), e.vpn...),
		MetadataBlock: append([]string(nil), e.metadata...),
	}
	// Resolve on every apply so a recreated cgroup's new ID is used.
	for _, p := range e.cgroups {
		m, err := ResolveCgroup(p, e.statCgroup)
		if err != nil {
			return fmt.Errorf("metadata block cgroup: %w", err)
		}
		spec.MetadataBlockCgroups = append(spec.MetadataBlockCgroups, m)
	}
	for _, f := range e.forwards {
		spec.DeviceForwards = append(spec.DeviceForwards, f)
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return fmt.Errorf("marshal firewall spec: %w", err)
	}
	return e.run(ctx, payload)
}

// SetMetadataBlock sets the instance metadata addresses dropped from every
// workload network and applies the table at once, so the block is live before
// any workload starts. Every later apply (network sync, device forward) keeps it.
// An empty list removes the block. The caller calls it on a node with a cloud
// account before starting workloads; with no helper it returns an error, because
// the block cannot be guaranteed.
func (e *HelperEnforcer) SetMetadataBlock(ctx context.Context, addrs []string) error {
	if e.helperBin == "" {
		return fmt.Errorf("metadata block needs the nexus-nft helper: %w", domain.ErrValidation)
	}
	norm, err := domain.NormalizeMetadataAddresses(addrs)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.metadata
	e.metadata = norm
	if err := e.applyLocked(ctx); err != nil {
		e.metadata = prev
		return err
	}
	return nil
}

// SetMetadataBlockCgroups sets the workload cgroup v2 paths (below the cgroup
// root, e.g. domain.DefaultWorkloadCgroups) whose sockets are dropped from the
// metadata addresses in the output hook, and applies the table at once. Every
// later apply keeps and re-resolves them. A path holding the daemon's own cgroup
// is refused. An empty list removes the output-hook block.
func (e *HelperEnforcer) SetMetadataBlockCgroups(ctx context.Context, paths []string) error {
	if e.helperBin == "" {
		return fmt.Errorf("metadata block needs the nexus-nft helper: %w", domain.ErrValidation)
	}
	norm := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		n, err := domain.NormalizeCgroupPath(p)
		if err != nil {
			return err
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		norm = append(norm, n)
	}
	sort.Strings(norm)
	if self, err := e.selfCgroup(); err == nil && self != "" {
		for _, n := range norm {
			if domain.CgroupPathUnder(self, n) {
				return fmt.Errorf("metadata block cgroup %q holds the daemon's own cgroup %q: %w", n, self, domain.ErrValidation)
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.cgroups
	e.cgroups = norm
	if err := e.applyLocked(ctx); err != nil {
		e.cgroups = prev
		return err
	}
	return nil
}

// MetadataBlockCgroups returns the cgroup paths the last successful apply matched.
func (e *HelperEnforcer) MetadataBlockCgroups() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.cgroups...)
}

// MetadataBlock returns the metadata addresses the last successful apply blocked.
func (e *HelperEnforcer) MetadataBlock() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.metadata...)
}

// AllowRemoteDeviceForward implements domain.RemoteDeviceFirewall.
func (e *HelperEnforcer) AllowRemoteDeviceForward(ctx context.Context, f domain.RemoteDeviceForward) error {
	if e.helperBin == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev, had := e.forwards[f.LeaseID]
	e.forwards[f.LeaseID] = f
	if err := e.applyLocked(ctx); err != nil {
		if had {
			e.forwards[f.LeaseID] = prev
		} else {
			delete(e.forwards, f.LeaseID)
		}
		return err
	}
	return nil
}

// RevokeRemoteDeviceForward implements domain.RemoteDeviceFirewall.
func (e *HelperEnforcer) RevokeRemoteDeviceForward(ctx context.Context, f domain.RemoteDeviceForward) error {
	if e.helperBin == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.forwards[f.LeaseID]; !ok {
		return nil
	}
	delete(e.forwards, f.LeaseID)
	return e.applyLocked(ctx)
}

// SyncNetworks converts networks and vpnIfaces into a PolicySpec and executes `<helperBin> apply`.
func (e *HelperEnforcer) SyncNetworks(ctx context.Context, networks []*domain.VirtualNetwork, _ []*domain.VM, vpnIfaces []string) error {
	if e.helperBin == "" {
		return nil
	}
	nets := make([]NetworkPolicy, 0, len(networks))
	for _, n := range networks {
		if n == nil {
			continue
		}
		nets = append(nets, NetworkPolicy{
			ID:            n.ID,
			Name:          n.Name,
			CIDR:          n.CIDR,
			BridgeName:    n.BridgeName,
			Isolation:     n.Isolation,
			VPNExpose:     n.VPNExpose,
			FirewallRules: n.FirewallRules,
		})
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.networks, e.vpn = nets, append([]string(nil), vpnIfaces...)
	return e.applyLocked(ctx)
}

// Teardown executes `<helperBin> teardown` to remove the `inet nexus` table.
func (e *HelperEnforcer) Teardown(ctx context.Context) error {
	if e.helperBin == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, e.helperBin, "teardown")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nexus-nft teardown: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// NoopEnforcer implements domain.FirewallEnforcer as a no-op when nexus-nft is absent or disabled.
type NoopEnforcer struct{}

func (NoopEnforcer) SyncNetworks(context.Context, []*domain.VirtualNetwork, []*domain.VM, []string) error {
	return nil
}

func (NoopEnforcer) Teardown(context.Context) error { return nil }

// AllowRemoteDeviceForward implements domain.RemoteDeviceFirewall as a no-op.
func (NoopEnforcer) AllowRemoteDeviceForward(context.Context, domain.RemoteDeviceForward) error {
	return nil
}

// RevokeRemoteDeviceForward implements domain.RemoteDeviceFirewall as a no-op.
func (NoopEnforcer) RevokeRemoteDeviceForward(context.Context, domain.RemoteDeviceForward) error {
	return nil
}
