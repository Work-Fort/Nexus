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
	publish  []domain.PublishRule
	allowed  []string

	status     func(ctx context.Context) ([]byte, error)
	statCgroup func(rel string) (uint64, error)
	selfCgroup func() (string, error)
}

var (
	_ domain.RemoteDeviceFirewall = (*HelperEnforcer)(nil)
	_ domain.PortPublisher        = (*HelperEnforcer)(nil)
)

// EnforcerOption adjusts a HelperEnforcer; tests use them to replace the
// helper call and the cgroup lookups.
type EnforcerOption func(*HelperEnforcer)

// WithApply replaces the nexus-nft helper call with run, which receives the
// JSON PolicySpec of every apply.
func WithApply(run func(ctx context.Context, payload []byte) error) EnforcerOption {
	return func(e *HelperEnforcer) { e.run = run }
}

// WithStatus replaces the helper's metadata-status call (the JSON
// LiveMetadataStatus of the live table).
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

// LiveMetadataStatus reads the live metadata block through the helper: the
// forward-chain addresses and the output-hook rules per cgroup, so an nft
// flush, a deleted chain or a foreign table swap shows. A bare JSON list (an
// older helper) is read as forward addresses with no output rules.
func (e *HelperEnforcer) LiveMetadataStatus(ctx context.Context) (LiveMetadataStatus, error) {
	var st LiveMetadataStatus
	if e.helperBin == "" {
		return st, fmt.Errorf("live metadata block needs the nexus-nft helper: %w", domain.ErrValidation)
	}
	out, err := e.status(ctx)
	if err != nil {
		return st, err
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &st.Forward); err != nil {
			return st, fmt.Errorf("parse nexus-nft metadata-status: %w", err)
		}
		return st, nil
	}
	if err := json.Unmarshal(trimmed, &st); err != nil {
		return st, fmt.Errorf("parse nexus-nft metadata-status: %w", err)
	}
	return st, nil
}

// LiveMetadataBlock returns the metadata addresses the live forward chain drops.
func (e *HelperEnforcer) LiveMetadataBlock(ctx context.Context) ([]string, error) {
	st, err := e.LiveMetadataStatus(ctx)
	if err != nil {
		return nil, err
	}
	return st.Forward, nil
}

// EnsureMetadataBlock re-applies the table when the live block differs from the
// remembered one: a forward address is missing, or an output-hook rule is
// missing for a matched cgroup and address, or matches a cgroup ID that is no
// longer the cgroup's current ID (the slice was recreated, e.g. after a user
// manager restart). The matched cgroups are re-stat'ed on every call; one that
// cannot be resolved also forces a re-apply, whose error is returned (the block
// cannot be guaranteed). It reports whether it re-applied; with no block set it
// does nothing.
func (e *HelperEnforcer) EnsureMetadataBlock(ctx context.Context) (bool, error) {
	e.mu.Lock()
	wanted := append([]string(nil), e.metadata...)
	cgroups := append([]string(nil), e.cgroups...)
	e.mu.Unlock()
	if len(wanted) == 0 {
		return false, nil
	}
	if !e.liveBlockMatches(ctx, wanted, cgroups) {
		if err := e.Reapply(ctx); err != nil {
			return true, err
		}
		return true, nil
	}
	return false, nil
}

// liveBlockMatches reports whether the live table holds the forward rules for
// wanted and, for each cgroup in cgroups (re-resolved now), an output rule per
// wanted address matching the cgroup's current ID.
func (e *HelperEnforcer) liveBlockMatches(ctx context.Context, wanted, cgroups []string) bool {
	live, err := e.LiveMetadataStatus(ctx)
	if err != nil {
		return false
	}
	if domain.CheckMetadataBlockInstalled(wanted, live.Forward).Status != domain.MetadataCheckOK {
		return false
	}
	if len(cgroups) == 0 {
		return true
	}
	have := make(map[LiveCgroupRule]struct{}, len(live.Output))
	for _, r := range live.Output {
		have[r] = struct{}{}
	}
	for _, p := range cgroups {
		m, err := ResolveCgroup(p, e.statCgroup)
		if err != nil {
			return false
		}
		for _, a := range wanted {
			if _, ok := have[LiveCgroupRule{Address: a, Path: m.Path, ID: m.ID}]; !ok {
				return false
			}
		}
	}
	return true
}

// applyLocked applies the remembered networks and forwards; e.mu is held.
func (e *HelperEnforcer) applyLocked(ctx context.Context) error {
	spec := PolicySpec{
		Networks:      append([]NetworkPolicy{}, e.networks...),
		VPNInterfaces: append([]string(nil), e.vpn...),
		MetadataBlock: append([]string(nil), e.metadata...),

		PublishRules:          append([]domain.PublishRule(nil), e.publish...),
		PublishAllowedSources: append([]string(nil), e.allowed...),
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

// SetPublishedPorts implements domain.PortPublisher: it replaces the published
// ports and their source allowlist and applies the table in one transaction.
// On failure the previous ports stay remembered and live, and the error is
// returned so the caller publishes nothing new. Publishing needs the helper.
func (e *HelperEnforcer) SetPublishedPorts(ctx context.Context, rules []domain.PublishRule, allowed []string) error {
	if e.helperBin == "" {
		if len(rules) == 0 {
			return nil
		}
		return fmt.Errorf("publishing endpoints needs the nexus-nft helper: %w", domain.ErrValidation)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prevRules, prevAllowed := e.publish, e.allowed
	e.publish = append([]domain.PublishRule(nil), rules...)
	e.allowed = append([]string(nil), allowed...)
	if err := e.applyLocked(ctx); err != nil {
		e.publish, e.allowed = prevRules, prevAllowed
		return err
	}
	return nil
}

// PublishedPorts returns the published-port rules last applied.
func (e *HelperEnforcer) PublishedPorts() []domain.PublishRule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]domain.PublishRule(nil), e.publish...)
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
