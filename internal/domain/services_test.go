// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"slices"
	"testing"
)

func TestClusterServiceSpecs(t *testing.T) {
	t.Parallel()
	const digest = "ghcr.io/example/svc@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	reg, err := RegistryServiceSpec(ClusterServiceConfig{
		ID:             "cluster-registry",
		Image:          digest,
		DataHostDir:    "/srv/nexus/registry",
		ListenAddr:     "10.0.0.10",
		Port:           5000,
		MemoryClaimGiB: 2,
	})
	if err != nil {
		t.Fatalf("RegistryServiceSpec: %v", err)
	}
	if !reg.Detached || !reg.RequireDigest || reg.Resources.MemoryBytes != 2<<30 || reg.Mounts[0].Target != "/var/lib/registry" {
		t.Fatalf("unexpected registry spec: %+v", reg)
	}
	if !slices.Contains(reg.Env, "REGISTRY_HTTP_ADDR=10.0.0.10:5000") {
		t.Errorf("registry env missing listen addr: %v", reg.Env)
	}

	sc, err := SCCacheServiceSpec(ClusterServiceConfig{
		ID:             "cluster-sccache",
		Image:          digest,
		DataHostDir:    "/srv/nexus/sccache",
		MemoryClaimGiB: 4,
	})
	if err != nil {
		t.Fatalf("SCCacheServiceSpec: %v", err)
	}
	if sc.Labels["nexus.cluster.service"] != "sccache" || sc.Mounts[0].Target != "/cache" {
		t.Errorf("unexpected sccache spec: %+v", sc)
	}

	gc, err := GoCacheServiceSpec(ClusterServiceConfig{
		ID:             "cluster-gocache",
		Image:          digest,
		DataHostDir:    "/srv/nexus/gocache",
		Port:           9091,
		MemoryClaimGiB: 4,
	})
	if err != nil {
		t.Fatalf("GoCacheServiceSpec: %v", err)
	}
	if !slices.Contains(gc.Command, "gocache-server") {
		t.Errorf("unexpected gocache cmd: %v", gc.Command)
	}

	// Non-digest tag rejected.
	_, err = RegistryServiceSpec(ClusterServiceConfig{
		ID:             "bad-reg",
		Image:          "registry:2",
		DataHostDir:    "/srv/nexus/registry",
		MemoryClaimGiB: 2,
	})
	if !errors.Is(err, ErrValidation) {
		t.Errorf("non-digest err = %v, want ErrValidation", err)
	}
}
