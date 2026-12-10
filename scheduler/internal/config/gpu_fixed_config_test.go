package config

import (
	"strings"
	"testing"
)

// gpu_clocks.external.fixed_domains: the clocks this machine's driver does not let nexus set.
func TestGPUFixedDomainsConfig(t *testing.T) {
	if c := loadGPU(t, ""); len(c.GPUClocks.External.FixedDomains) != 0 {
		t.Errorf("default %v, want none", c.GPUClocks.External.FixedDomains)
	}
	c := loadGPU(t, "gpu_clocks:\n  external:\n    fixed_domains: [sclk, mclk]\n")
	if got := strings.Join(c.GPUClocks.External.FixedDomains, ","); got != "sclk,mclk" {
		t.Errorf("fixed_domains %q", got)
	}
	if err := validGPU(c).Validate("x"); err != nil {
		t.Errorf("valid list: %v", err)
	}
	for _, bad := range []string{`["Sclk"]`, `["gpu clock"]`, `[""]`, `["0sclk"]`} {
		c := validGPU(loadGPU(t, "gpu_clocks:\n  external:\n    fixed_domains: "+bad+"\n"))
		if err := c.Validate("x"); err == nil || !strings.Contains(err.Error(), "gpu_clocks.external.fixed_domains") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
