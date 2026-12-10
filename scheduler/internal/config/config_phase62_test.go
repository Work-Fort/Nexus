// SPDX-License-Identifier: Apache-2.0
package config

import (
	"strings"
	"testing"
)

func TestPhase62ConfigValidation(t *testing.T) {
	base := `
listen: ["127.0.0.1:8377"]
machine:
  name: node-a
  kind: fake
  fake_root: /tmp/fake
server:
  base_url: "http://127.0.0.1:8080"
baseline:
  unit_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
results_root: /tmp/results
tools:
  some_tool:
    argv: [python3]
`
	t.Run("container runner requires default_image", func(t *testing.T) {
		doc := base + "runner:\n  step_launch: container\n"
		err := load(t, doc).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), "runner.default_image") {
			t.Fatalf("expected runner.default_image error, got: %v", err)
		}
		docOK := doc + "  default_image: docker.io/library/alpine:latest\n"
		if err := load(t, docOK).Validate("config.yaml"); err != nil {
			t.Fatalf("valid container runner config failed: %v", err)
		}
	})

	t.Run("consensus and ephemeral constraints", func(t *testing.T) {
		badEph := base + `
cluster:
  ephemeral: true
  consensus:
    enabled: true
    role: voter
`
		err := load(t, badEph).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), "ephemeral node") {
			t.Fatalf("expected ephemeral voter rejection, got: %v", err)
		}

		badVIP := base + `
cluster:
  consensus:
    enabled: true
    role: witness
    vip:
      enabled: true
      cidr: 10.0.0.10/24
      interface: eth0
`
		err = load(t, badVIP).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), "vip") {
			t.Fatalf("expected witness VIP rejection, got: %v", err)
		}

		goodRaft := base + `
cluster:
  taints:
    - {key: gpu, value: a100, effect: NoSchedule}
  consensus:
    enabled: true
    role: voter
    tick_ms: 50
    peers:
      - {id: node-a, role: voter, address: "http://127.0.0.1:8377"}
      - {id: node-b, role: voter, address: "http://127.0.0.2:8377"}
      - {id: wit-1, role: witness, address: "http://127.0.0.3:8377"}
    vip:
      enabled: true
      cidr: 10.0.0.99/24
      interface: eth0
interactive:
  enabled: true
  total_memory_gib: 128
  total_cores: 32
  desktop_memory_gib: 32
  desktop_cores: 8
  away_borrow_memory_gib: 16
caches:
  gocache_dir: /tmp/gocache
  shared_checkout_dir: /tmp/checkouts
  registry_url: http://127.0.0.1:5000
rdma:
  enabled: true
  bw_duration_s: 2
`
		if err := load(t, goodRaft).Validate("config.yaml"); err != nil {
			t.Fatalf("expected full Phase 6.2 config to validate, got: %v", err)
		}
	})

	t.Run("interactive invalid desktop reserve", func(t *testing.T) {
		doc := base + `
interactive:
  enabled: true
  total_memory_gib: 64
  total_cores: 16
  desktop_memory_gib: 64
  desktop_cores: 4
`
		err := load(t, doc).Validate("config.yaml")
		if err == nil || !strings.Contains(err.Error(), "desktop_memory_gib") {
			t.Fatalf("expected desktop_memory_gib error, got: %v", err)
		}
	})
}
