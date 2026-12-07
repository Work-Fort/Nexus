package config

import (
	"strings"
	"testing"
)

// disk: empty by default (off); the scan interval defaults to 15 minutes.
func TestDiskDefaultsToOff(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\n")
	if c.DiskSettings().Enabled() || c.Disk.ScanMinutes != 15 {
		t.Errorf("default: %+v", c.Disk)
	}
	if err := yieldCfg(nil, 3).Validate("config.yaml"); err != nil {
		t.Errorf("a config without disk: %v", err)
	}
	if c.Policy().Disk.Enabled() {
		t.Error("the policy has disk settings by default")
	}
}

func TestDiskBlockIsRead(t *testing.T) {
	c := load(t, `disk:
  volumes:
    - {name: root, path: /, min_free_gib: 60}
    - {name: cold, path: /mnt/cold, min_free_gib: 100.5}
  model_roots:
    - {name: models, path: /models}
    - {name: "cold-models", path: "/mnt/cold/my models"}
  scan_minutes: 30
`)
	d := c.Policy().Disk
	if len(d.Volumes) != 2 || d.Volumes[1].Name != "cold" || d.Volumes[1].MinFreeGiB != 100.5 || d.Volumes[1].Path != "/mnt/cold" {
		t.Errorf("volumes: %+v", d.Volumes)
	}
	if len(d.Roots) != 2 || d.Roots[1].Path != "/mnt/cold/my models" || d.ScanMinutes != 30 {
		t.Errorf("roots: %+v scan %d", d.Roots, d.ScanMinutes)
	}
	if v, ok := d.Volume("cold"); !ok || v.MinFreeGiB != 100.5 {
		t.Errorf("Volume: %+v %v", v, ok)
	}
	cfg := yieldCfg(nil, 3)
	cfg.Disk = c.Disk
	if err := cfg.Validate("config.yaml"); err != nil {
		t.Errorf("validate: %v", err)
	}
}

func TestDiskValidation(t *testing.T) {
	for name, tc := range map[string]struct{ doc, want string }{
		"scan 0 written":              {"disk:\n  scan_minutes: 0\n", "disk.scan_minutes"},
		"scan too large":              {"disk:\n  scan_minutes: 1441\n", "disk.scan_minutes"},
		"a relative path":             {"disk:\n  volumes: [{name: root, path: mnt, min_free_gib: 1}]\n", "disk.volumes[0].path"},
		"a bad name":                  {"disk:\n  model_roots: [{name: \"a b\", path: /m}]\n", "disk.model_roots[0].name"},
		"a negative minimum":          {"disk:\n  volumes: [{name: root, path: /, min_free_gib: -1}]\n", "min_free_gib"},
		"a root on an unknown volume": {"disk:\n  volumes: [{name: root, path: /}]\n  model_roots: [{name: m, path: /m, volume: cold}]\n", "disk.model_roots[0].volume"},
		"the same name twice":         {"disk:\n  volumes: [{name: root, path: /}, {name: root, path: /mnt}]\n", "used twice"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, tc.doc)
			cfg := yieldCfg(nil, 3)
			cfg.Disk = c.Disk
			if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
