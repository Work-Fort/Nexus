// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ClusterServiceConfig configures a persistent cluster infrastructure container such as an
// OCI registry or a shared compiler cache backend.
type ClusterServiceConfig struct {
	ID             string
	Image          string
	DataHostDir    string
	ListenAddr     string
	Port           int
	MemoryClaimGiB int
	ExtraEnv       []string
	Labels         map[string]string
}

func (c ClusterServiceConfig) listenEndpoint(defaultPort int) string {
	addr := strings.TrimSpace(c.ListenAddr)
	if addr == "" {
		addr = "0.0.0.0"
	}
	port := c.Port
	if port <= 0 {
		port = defaultPort
	}
	return net.JoinHostPort(addr, strconv.Itoa(port))
}

func baseClusterServiceSpec(cfg ClusterServiceConfig, serviceRole, targetDir string, cmd, env []string) (WorkloadSpec, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		return WorkloadSpec{}, fmt.Errorf("service id is required: %w", ErrValidation)
	}
	if strings.TrimSpace(cfg.DataHostDir) == "" {
		return WorkloadSpec{}, fmt.Errorf("service %q data_host_dir is required: %w", cfg.ID, ErrValidation)
	}
	if cfg.MemoryClaimGiB <= 0 {
		return WorkloadSpec{}, fmt.Errorf("service %q memory_claim_gib must be positive: %w", cfg.ID, ErrValidation)
	}

	labels := map[string]string{
		"nexus.cluster.service": serviceRole,
	}
	for k, v := range cfg.Labels {
		labels[k] = v
	}
	mergedEnv := append([]string(nil), env...)
	mergedEnv = append(mergedEnv, cfg.ExtraEnv...)

	spec := WorkloadSpec{
		ID:            cfg.ID,
		Runtime:       RuntimeContainerd,
		Isolation:     IsolationRunc,
		Image:         cfg.Image,
		RequireDigest: true,
		Command:       cmd,
		Env:           mergedEnv,
		Mounts: []WorkloadMount{
			{
				Type:     MountBind,
				Source:   cfg.DataHostDir,
				Target:   targetDir,
				ReadOnly: false,
			},
		},
		Resources: ResourceLimits{
			MemoryBytes: int64(cfg.MemoryClaimGiB) << 30,
		},
		Network: NetworkSpec{
			Mode: NetworkHost,
		},
		Labels:   labels,
		Detached: true,
	}
	if err := spec.Validate(); err != nil {
		return WorkloadSpec{}, err
	}
	return spec, nil
}

// RegistryServiceSpec builds a containerd WorkloadSpec for the cluster OCI registry container.
func RegistryServiceSpec(cfg ClusterServiceConfig) (WorkloadSpec, error) {
	endpoint := cfg.listenEndpoint(5000)
	env := []string{
		"REGISTRY_HTTP_ADDR=" + endpoint,
		"REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY=/var/lib/registry",
	}
	return baseClusterServiceSpec(cfg, "registry", "/var/lib/registry", nil, env)
}

// SCCacheServiceSpec builds a containerd WorkloadSpec for the cluster sccache WebDAV store.
func SCCacheServiceSpec(cfg ClusterServiceConfig) (WorkloadSpec, error) {
	endpoint := cfg.listenEndpoint(9090)
	env := []string{
		"SCCACHE_STORAGE_DIR=/cache",
		"SCCACHE_WEBDAV_LISTEN=" + endpoint,
	}
	return baseClusterServiceSpec(cfg, "sccache", "/cache", nil, env)
}

// GoCacheServiceSpec builds a containerd WorkloadSpec for the shared GOCACHEPROG backend.
func GoCacheServiceSpec(cfg ClusterServiceConfig) (WorkloadSpec, error) {
	endpoint := cfg.listenEndpoint(9091)
	cmd := []string{"nexus", "gocache-server", "--listen", endpoint, "--dir", "/cache"}
	return baseClusterServiceSpec(cfg, "gocache", "/cache", cmd, nil)
}
