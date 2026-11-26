package config

import (
	"strings"
	"testing"
)

// baseline.manage defaults to true; false needs an engine, since only engine jobs can run
// when the daemon leaves the baseline server alone.
func TestBaselineManage(t *testing.T) {
	if c := load(t, "listen: 127.0.0.1:8377\n"); !c.ManagesBaseline() {
		t.Error("the baseline is managed by default")
	}
	c := load(t, "listen: 127.0.0.1:8377\nserver: {base_url: \"http://127.0.0.1:8080\"}\nbaseline: {unit_sha256: \""+strings.Repeat("0", 64)+"\", manage: false}\nresults_root: /var/tmp/r\n")
	if c.ManagesBaseline() {
		t.Fatal("manage false was not read")
	}
	if err := c.Validate(""); err == nil || !strings.Contains(err.Error(), "baseline.manage") {
		t.Errorf("manage false without an engine: %v", err)
	}
}
