// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/nftables"
)

// metadataBlocker is the part of the nftables helper the cloud-broker guards use.
type metadataBlocker interface {
	SetMetadataBlock(ctx context.Context, addrs []string) error
	SetMetadataBlockCgroups(ctx context.Context, paths []string) error
}

// cgroupExists reports whether rel (below the cgroup v2 root) is a cgroup; a
// variable so tests never read the host's cgroups.
var cgroupExists = func(rel string) bool {
	fi, err := os.Stat(filepath.Join("/sys/fs/cgroup", rel))
	return err == nil && fi.IsDir()
}

// ensureEngineSlice starts the engine slice (in the user manager unless the
// daemon runs as root) so its cgroup exists for the output-hook rule before
// the first engine starts; a variable so tests never call systemctl.
var ensureEngineSlice = func(ctx context.Context, uid int) error {
	args := []string{"start", domain.EngineSlice}
	if uid != 0 {
		args = append([]string{"--user"}, args...)
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// installMetadataBlock installs the instance metadata block on a node with a
// cloud account: forward-hook drops for every workload network and output-hook
// drops for the workload cgroups (the engines' slice included). It fails when
// no helper is available or no workload cgroup exists, so the daemon never
// starts a workload unprotected.
func installMetadataBlock(ctx context.Context, fw metadataBlocker, uid int) error {
	if fw == nil {
		return fmt.Errorf("node has a cloud account but the nexus-nft helper is not available (set nft-helper; vm-enabled must stay true): %w", domain.ErrValidation)
	}
	addrs, err := domain.MetadataBlockAddresses()
	if err != nil {
		return err
	}
	if err := fw.SetMetadataBlock(ctx, addrs); err != nil {
		return fmt.Errorf("install metadata block: %w", err)
	}
	if err := ensureEngineSlice(ctx, uid); err != nil {
		log.Warn("metadata block: could not start the engine slice", "slice", domain.EngineSlice, "err", err)
	}
	found, missing, err := domain.SelectWorkloadCgroups(domain.WorkloadCgroups(uid), cgroupExists)
	if err != nil {
		return fmt.Errorf("install metadata block: %w", err)
	}
	for _, m := range missing {
		log.Warn("metadata block: workload cgroup not present, output-hook rule skipped", "cgroup", m)
	}
	// engines always start in the engine slice (systemd-run --user --slice), and
	// their network helper sends from it in the host netns: it must be matched
	if err := domain.CheckWorkloadCgroupAllowedIn(true, domain.UserEngineCgroup(uid), found, "engine slice", domain.EngineSlice); err != nil {
		return fmt.Errorf("install metadata block: %w", err)
	}
	if err := fw.SetMetadataBlockCgroups(ctx, found); err != nil {
		return fmt.Errorf("install metadata block: %w", err)
	}
	return nil
}

// prepareFirewall creates the nexus-nft helper enforcer named helper (nil when
// none is configured or found) and, on a node with a cloud account, installs
// the metadata block on it at once: before RestoreVMs reconciles networks or
// any monitor starts a workload. Every later apply keeps the block.
func prepareFirewall(ctx context.Context, helper string, broker bool, uid int, lookPath func(string) (string, error), newEnforcer func(string) *nftables.HelperEnforcer) (*nftables.HelperEnforcer, error) {
	var he *nftables.HelperEnforcer
	if helper != "" {
		if resolved, err := lookPath(helper); err != nil {
			log.Warn("nft helper not found, VPC firewall enforcement disabled", "helper", helper)
		} else {
			he = newEnforcer(resolved)
		}
	}
	if broker {
		var mb metadataBlocker
		if he != nil {
			mb = he
		}
		if err := installMetadataBlock(ctx, mb, uid); err != nil {
			return nil, fmt.Errorf("cloud broker: %w", err)
		}
	}
	return he, nil
}

// liveMetadataBlock reads the metadata addresses the live firewall table drops
// through the configured nexus-nft helper (config check on a cloud broker).
func liveMetadataBlock(ctx context.Context) ([]string, error) {
	helper := config.GetString("nft-helper")
	if helper == "" {
		return nil, fmt.Errorf("nft-helper is not configured: %w", domain.ErrValidation)
	}
	resolved, err := exec.LookPath(helper)
	if err != nil {
		return nil, fmt.Errorf("nft helper %q: %w", helper, err)
	}
	return nftables.NewHelperEnforcer(resolved).LiveMetadataBlock(ctx)
}
