package config

import (
	"strings"
	"testing"
)

const harnessDoc = `scheduler:
  isolated:
    trusted_fixture_harness:
      enabled: true
      allowed_submitters: [apikey:fixture-runner]
      allowed_discovery_peers: [head-a]
      fixtures:
        ci:
          profile: kata_offline
          image: registry.example.org/fixture@sha256:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `
          steps:
            - name: build
              tool: make
              argv: [make]
`

func TestTrustedFixtureHarnessDefaultOff(t *testing.T) {
	c, err := loadInference(t, "scheduler:\n  machine_name: m\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Isolated.TrustedFixtureHarness.Enabled {
		t.Fatal("harness enabled by default")
	}
}

func TestTrustedFixtureHarnessLoads(t *testing.T) {
	c, err := loadInference(t, harnessDoc)
	if err != nil {
		t.Fatal(err)
	}
	f := c.Isolated.TrustedFixtureHarness.Fixtures["ci"]
	if f.Name != "ci" || len(f.Steps) != 1 || f.Steps[0].Argv[0] != "make" {
		t.Fatalf("fixture: %+v", f)
	}
}

func TestTrustedFixtureHarnessInvalidFailsLoad(t *testing.T) {
	for name, doc := range map[string]string{
		"bare enabled":         "scheduler:\n  isolated:\n    trusted_fixture_harness:\n      enabled: true\n",
		"no submitters":        strings.Replace(harnessDoc, "allowed_submitters: [apikey:fixture-runner]", "allowed_submitters: []", 1),
		"no discovery peers":   strings.Replace(harnessDoc, "allowed_discovery_peers: [head-a]", "allowed_discovery_peers: []", 1),
		"mutable tag":          strings.Replace(harnessDoc, "fixture@sha256:"+strings.Repeat("a", 64), "fixture:latest", 1),
		"empty argv":           strings.Replace(harnessDoc, "argv: [make]", "argv: []", 1),
		"no tool":              strings.Replace(harnessDoc, "tool: make", "tool: \"\"", 1),
		"unknown profile":      strings.Replace(harnessDoc, "kata_offline", "runc", 1),
		"inference no ceiling": strings.Replace(harnessDoc, "profile: kata_offline", "profile: kata_inference\n          inference_endpoint: main", 1),
		"pinned env":           strings.Replace(harnessDoc, "argv: [make]", "argv: [make]\n              env: {A: b}", 1),
		"pinned inputs":        strings.Replace(harnessDoc, "argv: [make]", "argv: [make]\n              inputs: [src]", 1),
		"ambiguous fixtures":   harnessDoc + "        ci-2:\n" + harnessDoc[strings.Index(harnessDoc, "        ci:\n")+len("        ci:\n"):],
		"auto head":            harnessDoc + "  cluster:\n    role: auto\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadInference(t, doc); err == nil || !strings.Contains(err.Error(), "trusted_fixture_harness") {
				t.Fatalf("loaded: %v", err)
			}
		})
	}
}
