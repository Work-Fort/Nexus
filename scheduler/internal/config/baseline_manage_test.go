package config

import (
	"strings"
	"testing"
)

// baseline.manage defaults to true. With it false and no engine the machine runs no model
// server: no server block, unit hash, tool or engine is needed, and memory.baseline_gib is
// refused (nothing claims it). A managed baseline still needs its server, hash and tools.
func TestBaselineManage(t *testing.T) {
	if c := load(t, "listen: 127.0.0.1:8377\n"); !c.ManagesBaseline() || c.NoModelServer() {
		t.Error("the baseline is managed by default")
	}
	c := load(t, "listen: 127.0.0.1:8377\nbaseline: {manage: false}\nresults_root: /var/tmp/r\nntfy: {topic: t}\nmachine: {kind: local}\n")
	if c.ManagesBaseline() || !c.NoModelServer() {
		t.Fatal("manage false without an engine is no model server")
	}
	if err := c.Validate(""); err != nil {
		t.Errorf("a machine without a model server, tools or engines: %v", err)
	}
	c = load(t, "listen: 127.0.0.1:8377\nbaseline: {manage: false}\nresults_root: /var/tmp/r\nntfy: {topic: t}\nmachine: {kind: local}\nmemory: {capacity_gib: 64, baseline_gib: 16}\n")
	if err := c.Validate(""); err == nil || !strings.Contains(err.Error(), "memory.baseline_gib: this machine runs no model server") {
		t.Errorf("baseline_gib without a model server: %v", err)
	}
	c = load(t, "listen: 127.0.0.1:8377\nbaseline: {manage: false}\nresults_root: /var/tmp/r\nntfy: {topic: t}\nmachine: {kind: local}\nserver: {base_url: nonsense}\n")
	if err := c.Validate(""); err == nil || !strings.Contains(err.Error(), "server.base_url") {
		t.Errorf("a bad base_url is still refused: %v", err)
	}
	for name, doc := range map[string]string{
		"server.base_url":      "listen: 127.0.0.1:8377\nresults_root: /var/tmp/r\nntfy: {topic: t}\n",
		"baseline.unit_sha256": "listen: 127.0.0.1:8377\nserver: {base_url: \"http://127.0.0.1:8080\"}\nresults_root: /var/tmp/r\nntfy: {topic: t}\n",
		"tools":                "listen: 127.0.0.1:8377\nserver: {base_url: \"http://127.0.0.1:8080\"}\nbaseline: {unit_sha256: \"" + strings.Repeat("0", 64) + "\"}\nresults_root: /var/tmp/r\nntfy: {topic: t}\n",
	} {
		if err := load(t, doc).Validate(""); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a managed baseline without %s: %v", name, err)
		}
	}
}
