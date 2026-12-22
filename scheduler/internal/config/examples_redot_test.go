// SPDX-License-Identifier: Apache-2.0
package config

import (
	"slices"
	"testing"
)

// The Redot web export example passes "config check" and says what it claims to.
func TestRedotWebExportExample(t *testing.T) {
	const path = "../../examples/redot-web-export.yaml"
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(path); err != nil {
		t.Fatalf("the example is not a valid configuration: %v", err)
	}
	if c.Runner.StepLaunch != "container" {
		t.Errorf("step_launch: %q", c.Runner.StepLaunch)
	}
	b := c.BuildSettings()
	if b == nil || b.Profiles["redot-web"] == nil {
		t.Fatal("no redot-web profile")
	}
	p := b.Profiles["redot-web"]
	if p.MemoryGiB != 4 || p.TimeoutMin != 30 || p.Network != "none" {
		t.Errorf("profile: %+v", p)
	}
	want := []string{"nexus-out/web/*", "nexus-out/web-index.json", "nexus-out/launch.json"}
	if !slices.Equal(p.Artifacts, want) {
		t.Errorf("artifacts: %q, want %q", p.Artifacts, want)
	}
}
