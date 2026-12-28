// SPDX-License-Identifier: Apache-2.0
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CloudAccountConfig is one entry of cloud.accounts: what this node needs to talk to a
// cloud account. The credentials file must name a profile that gets its credentials from a
// credential helper; static keys are refused.
type CloudAccountConfig struct {
	Provider        string `koanf:"provider" json:"provider"`
	Region          string `koanf:"region" json:"region"`
	CredentialsFile string `koanf:"credentials_file" json:"credentials_file"`
	Profile         string `koanf:"profile" json:"profile,omitempty"`
}

// CloudBootstrapConfig is the cloud block of the YAML bootstrap.
type CloudBootstrapConfig struct {
	Accounts map[string]*CloudAccountConfig `koanf:"accounts" json:"accounts,omitempty"`
}

// cloudCredentialsCheck is the credential loader's check; a variable so tests can run
// without files owned by the test user's uid assumptions.
var cloudCredentialsCheck = credentials.Check

// CloudAccountNames returns the names of this node's cloud accounts, sorted.
func (c *Config) CloudAccountNames() []string {
	out := make([]string, 0, len(c.Cloud.Accounts))
	for n := range c.Cloud.Accounts {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// CloudAccountSet returns this node's account names as a set.
func (c *Config) CloudAccountSet() map[string]bool {
	out := make(map[string]bool, len(c.Cloud.Accounts))
	for n := range c.Cloud.Accounts {
		out[n] = true
	}
	return out
}

// validateCloud checks the cloud bootstrap and the cloud_pools section (section 8.1). A
// node with a cloud account refuses to start unless every check holds.
func (c *Config) validateCloud() error {
	for _, name := range c.CloudPools.Names() {
		p := c.CloudPools[name]
		if p == nil {
			return fmt.Errorf("config: cloud_pools.%s: empty pool definition", name)
		}
		if err := p.Validate(name); err != nil {
			return errors.New("config: " + err.Error())
		}
	}
	if len(c.Cloud.Accounts) == 0 {
		return nil
	}
	// A node that runs local workloads must start every step in a container, so no step
	// runs as a host process beside the cloud credentials. A broker-only node
	// (scheduler.local_workloads: false) refuses every local step, so its step_launch does
	// not matter and it needs no container runtime.
	if c.AllowsLocalWorkloads() && c.Runner.StepLaunch != "container" {
		return errors.New("config: cloud.accounts: a node with a cloud account requires runner.step_launch: container (no step may run as a host process beside cloud credentials); a broker-only node sets scheduler.local_workloads: false instead")
	}
	for _, name := range c.CloudAccountNames() {
		a := c.Cloud.Accounts[name]
		pre := "config: cloud.accounts." + name
		if !domain.ValidCloudName(name) {
			return errors.New(pre + ": an account name is 1 to 32 characters of [a-z0-9-]")
		}
		if a == nil {
			return errors.New(pre + ": provider, region and credentials_file are required")
		}
		switch {
		case a.Provider != "aws":
			return fmt.Errorf("%s.provider: must be aws (got %q)", pre, a.Provider)
		case strings.TrimSpace(a.Region) == "":
			return errors.New(pre + ".region: required")
		case !filepath.IsAbs(a.CredentialsFile):
			return errors.New(pre + ".credentials_file: an absolute path (required)")
		}
		if _, err := cloudCredentialsCheck(a.CredentialsFile, a.Profile, os.Getuid()); err != nil {
			return fmt.Errorf("%s: %w", pre, err)
		}
		if err := c.cloudFileMountable(a.CredentialsFile); err != nil {
			return fmt.Errorf("%s.credentials_file: %w", pre, err)
		}
	}
	return nil
}

// cloudFileMountable refuses a build profile volume or tool working directory that would
// put the credentials file or its directory inside a step's container.
func (c *Config) cloudFileMountable(file string) error {
	dir := filepath.Dir(filepath.Clean(file))
	covers := func(host string) bool {
		host = filepath.Clean(host)
		return host == "/" || host == dir || host == file ||
			strings.HasPrefix(dir+"/", host+"/") || strings.HasPrefix(host+"/", dir+"/")
	}
	if c.Builds != nil {
		for name, pc := range c.Builds.Profiles {
			if pc == nil {
				continue
			}
			for _, v := range pc.Volumes {
				host, _, _ := strings.Cut(v, ":")
				if filepath.IsAbs(host) && covers(host) {
					return fmt.Errorf("builds.profiles.%s.volumes mounts %q, which covers the credentials file", name, host)
				}
			}
		}
	}
	for name, t := range c.Tools {
		if t.Cwd != "" && filepath.IsAbs(t.Cwd) && covers(t.Cwd) {
			return fmt.Errorf("tools.%s.cwd %q covers the credentials file", name, t.Cwd)
		}
	}
	return nil
}

// CloudBrokerFunc reports whether a pool gets a remote runner on this node and, when
// not, why (the daemon's cloud backend factory).
type CloudBrokerFunc func(name string, p *domain.CloudPool) (bool, string)

// CloudCheckLines describes the cloud bootstrap and pools for config check output. It holds
// no credential material. brokered decides each pool's state; nil only checks that the
// pool's account is configured here.
func (c *Config) CloudCheckLines(brokered CloudBrokerFunc) []string {
	var out []string
	accounts := c.CloudAccountSet()
	for _, n := range c.CloudAccountNames() {
		a := c.Cloud.Accounts[n]
		out = append(out, fmt.Sprintf("cloud account %s: provider %s, region %s, credential helper ok", n, a.Provider, a.Region))
	}
	for _, n := range c.CloudPools.Names() {
		p := c.CloudPools[n]
		state := "brokered here"
		switch {
		case !accounts[p.Account]:
			state = "not brokered on this node"
		case brokered != nil:
			if ok, why := brokered(n, p); !ok {
				state = "not brokered on this node (" + why + ")"
			}
		}
		out = append(out, fmt.Sprintf("cloud pool %s: account %s, %s, max_concurrent %d", n, p.Account, state, p.MaxConcurrent))
	}
	if keys := credentials.StaticKeysInEnv(os.Environ()); len(keys) > 0 && len(accounts) > 0 {
		out = append(out, "warning: long-lived provider keys are visible in the environment ("+strings.Join(keys, ", ")+"); Nexus does not use them")
	}
	return out
}

// parseCloudPoolsInto decodes a stored cloud_pools section onto cfg.
func parseCloudPoolsInto(cfg *Config, raw json.RawMessage) error {
	pools, err := domain.ParseCloudPools(raw)
	if err != nil {
		return err
	}
	cfg.CloudPools = pools
	return nil
}
