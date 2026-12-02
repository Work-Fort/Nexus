package config

import (
	"strings"
	"testing"
	"time"
)

const tierDisk = `disk:
  volumes:
    - {name: fast, path: /, min_free_gib: 100}
    - {name: cold, path: /mnt/cold, min_free_gib: 10}
  model_roots:
    - {name: models, path: /models, volume: fast}
    - {name: cold-models, path: /mnt/cold/models, volume: cold}
`

func TestTieringIsOffByDefault(t *testing.T) {
	c := load(t, tierDisk)
	if _, ok := c.Policy().Disk.Tier(); ok || c.DiskSettings().Tiering.Enabled {
		t.Error("tiering is on without being asked")
	}
	// when it is on, nothing is mounted unless a command says so, and a unit settles for 15 minutes
	c = load(t, tierDisk+"  tiering: {enabled: true, fast_root: models, cold_root: cold-models}\n")
	if p, ok := c.Policy().Disk.Tier(); !ok || len(p.MountCommand) != 0 || p.Settle != 15*time.Minute {
		t.Errorf("defaults: %+v", p)
	}
}

func TestTieringIsRead(t *testing.T) {
	c := load(t, tierDisk+"  tiering: {enabled: true, fast_root: models, cold_root: cold-models, settle_min: 30, mount_command: [mount, /mnt/cold]}\n")
	p, ok := c.Policy().Disk.Tier()
	if !ok || p.Fast.Path != "/models" || p.FastVol.MinFreeGiB != 100 || p.Cold.Path != "/mnt/cold/models" || p.ColdVol.Name != "cold" || p.Settle != 30*time.Minute || len(p.MountCommand) != 2 || p.MountCommand[0] != "mount" {
		t.Errorf("plan: %+v %v", p, ok)
	}
	if err := c.Policy().Disk.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
}

func TestTieringValidation(t *testing.T) {
	for name, tc := range map[string]struct{ tier, want string }{
		"unknown fast":    {"{enabled: true, fast_root: nope, cold_root: cold-models}", "disk.tiering.fast_root"},
		"unknown cold":    {"{enabled: true, fast_root: models, cold_root: nope}", "disk.tiering.cold_root"},
		"same root":       {"{enabled: true, fast_root: models, cold_root: models}", "same root"},
		"settle negative": {"{enabled: true, fast_root: models, cold_root: cold-models, settle_min: -1}", "settle_min"},
		"keep absolute":   {"{enabled: true, fast_root: models, cold_root: cold-models, keep: [/etc]}", "disk.tiering.keep"},
		"keep dotdot":     {"{enabled: true, fast_root: models, cold_root: cold-models, keep: [a/../../b]}", "disk.tiering.keep"},
		"mount sudo":      {"{enabled: true, fast_root: models, cold_root: cold-models, mount_command: [sudo, mount, /x]}", "sudo"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, tierDisk+"  tiering: "+tc.tier+"\n")
			err := c.Policy().Disk.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	// a root without a volume has no floor
	c := load(t, `disk:
  volumes: [{name: fast, path: /, min_free_gib: 1}]
  model_roots:
    - {name: models, path: /models, volume: fast}
    - {name: cold-models, path: /mnt/cold/models}
  tiering: {enabled: true, fast_root: models, cold_root: cold-models}
`)
	if err := c.Policy().Disk.Validate(); err == nil || !strings.Contains(err.Error(), "needs a volume") {
		t.Errorf("no volume: %v", err)
	}
	// both roots on one volume free nothing
	c = load(t, `disk:
  volumes: [{name: fast, path: /, min_free_gib: 1}]
  model_roots:
    - {name: a, path: /a, volume: fast}
    - {name: b, path: /b, volume: fast}
  tiering: {enabled: true, fast_root: a, cold_root: b}
`)
	if err := c.Policy().Disk.Validate(); err == nil || !strings.Contains(err.Error(), "same volume") {
		t.Errorf("same volume: %v", err)
	}
}
