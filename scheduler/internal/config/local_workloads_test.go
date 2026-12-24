// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

// scheduler.local_workloads: false makes a broker-only node: no model server is managed by
// default (no server block, unit hash or tools needed, even with shared engine definitions),
// and baseline.manage true or rdma.enabled is refused.
func TestLocalWorkloadsFalse(t *testing.T) {
	const base = "listen: 127.0.0.1:8377\nlocal_workloads: false\nresults_root: /var/tmp/r\nntfy: {topic: t}\nmachine: {kind: local}\n"
	c := load(t, base)
	if c.AllowsLocalWorkloads() || c.ManagesBaseline() || !c.NoModelServer() {
		t.Fatalf("local=%v manages=%v noserver=%v", c.AllowsLocalWorkloads(), c.ManagesBaseline(), c.NoModelServer())
	}
	if err := c.Validate(""); err != nil {
		t.Fatalf("broker-only node: %v", err)
	}
	for want, extra := range map[string]string{
		"baseline.manage": "baseline: {manage: true}\n",
		"rdma.enabled":    "rdma: {enabled: true}\n",
	} {
		if err := load(t, base+extra).Validate(""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s with local_workloads false: %v", want, err)
		}
	}
	if c := load(t, "listen: 127.0.0.1:8377\n"); !c.AllowsLocalWorkloads() {
		t.Error("local workloads are allowed by default")
	}
}
