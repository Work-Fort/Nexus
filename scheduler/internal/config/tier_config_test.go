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

// An absolute keep entry under the fast root is the same as that path relative to it, and
// container_models is read: the plan has both.
func TestTieringKeepAbsolute(t *testing.T) {
	c := load(t, tierDisk+"  tiering: {enabled: true, fast_root: models, cold_root: cold-models, keep: [/models/qwen3.8-27b, base/q4]}\n")
	if err := c.Policy().Disk.Validate(); err != nil {
		t.Fatal(err)
	}
	p, ok := c.Policy().Disk.Tier()
	if !ok || strings.Join(p.Keep, ",") != "qwen3.8-27b,base/q4" {
		t.Errorf("plan: %+v", p)
	}
}

func TestTieringValidation(t *testing.T) {
	for name, tc := range map[string]struct{ tier, want string }{
		"unknown fast":               {"{enabled: true, fast_root: nope, cold_root: cold-models}", "disk.tiering.fast_root"},
		"unknown cold":               {"{enabled: true, fast_root: models, cold_root: nope}", "disk.tiering.cold_root"},
		"same root":                  {"{enabled: true, fast_root: models, cold_root: models}", "same root"},
		"settle negative":            {"{enabled: true, fast_root: models, cold_root: cold-models, settle_min: -1}", "settle_min"},
		"keep absolute":              {"{enabled: true, fast_root: models, cold_root: cold-models, keep: [/etc]}", "disk.tiering.keep"},
		"keep outside the fast root": {"{enabled: true, fast_root: models, cold_root: cold-models, keep: [/modelsx/a]}", "disk.tiering.keep"},
		"keep absolute dotdot":       {"{enabled: true, fast_root: models, cold_root: cold-models, keep: [/models/a/../../etc]}", "disk.tiering.keep"},
		"keep off, still checked":    {"{enabled: false, fast_root: models, cold_root: cold-models, keep: [/etc]}", "disk.tiering.keep"},
		"keep dotdot":                {"{enabled: true, fast_root: models, cold_root: cold-models, keep: [a/../../b]}", "disk.tiering.keep"},
		"mount sudo":                 {"{enabled: true, fast_root: models, cold_root: cold-models, mount_command: [sudo, mount, /x]}", "sudo"},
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

const tierPeers = `peers:
  list:
    - {name: store, url: "http://store.example:8080", link: 10.9.0.1}
    - {name: plain, url: "http://plain.example:8080"}
`

func TestTieringSources(t *testing.T) {
	c := load(t, tierDisk+`  tiering:
    enabled: true
    fast_root: models
    cold_root: cold-models
    serve: [cold]
    sources:
      - {peer: store, root: cold, copy: [rsync, -a, "--files-from={files_from}", "{peer_host}:{src_root}/", "{dst_root}/"], timeout_min: 60, stall_min: 5}
      - {peer: plain, root: fast, copy: [cp, "{unit}"]}
`+tierPeers)
	if err := c.Policy().Disk.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	p, ok := c.Policy().Disk.Tier()
	if !ok || len(p.Sources) != 2 || len(p.Serve) != 1 || p.Serve[0] != "cold" {
		t.Fatalf("plan: %+v", p)
	}
	s := p.Sources[0]
	if s.Host != "10.9.0.1" || s.Timeout() != time.Hour || s.Stall() != 5*time.Minute || p.Sources[1].Host != "plain.example" || p.Sources[1].Timeout() != 12*time.Hour || p.Sources[1].Stall() != 10*time.Minute {
		t.Errorf("sources: %+v", p.Sources)
	}
	got := s.ExpandCopy(map[string]string{"files_from": "/f", "peer_host": "h", "src_root": "/s", "dst_root": "/d"})
	if got[2] != "--files-from=/f" || got[3] != "h:/s/" || got[4] != "/d/" {
		t.Errorf("expanded: %q", got)
	}
}

func TestTieringSourceValidation(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"bad root":    {"{peer: store, root: warm, copy: [cp]}", "root"},
		"no copy":     {"{peer: store, root: cold}", "copy"},
		"no peer":     {"{root: cold, copy: [cp]}", "peer"},
		"sudo":        {"{peer: store, root: cold, copy: [sudo, rsync]}", "sudo"},
		"unknown var": {"{peer: store, root: cold, copy: [cp, \"{where}\"]}", "{where}"},
		"negative":    {"{peer: store, root: cold, copy: [cp], stall_min: -1}", "stall_min"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, tierDisk+"  tiering: {enabled: true, fast_root: models, cold_root: cold-models, sources: ["+tc.src+"]}\n"+tierPeers)
			err := c.Policy().Disk.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	c := load(t, tierDisk+"  tiering: {enabled: true, fast_root: models, cold_root: cold-models, serve: [warm]}\n"+tierPeers)
	if err := c.Policy().Disk.Validate(); err == nil || !strings.Contains(err.Error(), "serve") {
		t.Errorf("serve: %v", err)
	}
}

// The baseline server's models mount is read, with /models as the container path, and checked.
func TestBaselineModelsMount(t *testing.T) {
	base := func(extra string) string {
		return "listen: 127.0.0.1:8377\nserver: {base_url: \"http://127.0.0.1:8080\"}\nbaseline: {unit_sha256: \"" + strings.Repeat("0", 64) + "\"" + extra + "}\nresults_root: /var/tmp/r\n"
	}
	c := load(t, base(", models_root_host: /home/u/gufo/models"))
	if m := c.DiskSettings().BaselineModels; m.Host != "/home/u/gufo/models" || m.Container != "/models" || !m.Known() {
		t.Errorf("mount: %+v", m)
	}
	if err := c.Validate(""); err != nil && strings.Contains(err.Error(), "baseline.") { // other settings are missing here
		t.Errorf("validate: %v", err)
	}
	if m := load(t, base("")).DiskSettings().BaselineModels; m.Known() {
		t.Errorf("unset: %+v", m)
	}
	for name, extra := range map[string]string{
		"relative host":      ", models_root_host: models",
		"relative container": ", models_root_host: /m, container_models: models",
		"container root":     ", models_root_host: /m, container_models: /",
	} {
		if err := load(t, base(extra)).Validate(""); err == nil || !strings.Contains(err.Error(), "baseline.") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
