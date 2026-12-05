package config

import (
	"strings"
	"testing"
)

// The machine whose cold storage is on a peer, and the peer that takes its retires.
const coldOnPeer = `  tiering:
    enabled: true
    fast_root: models
    serve: [fast]
    cold: {peer: store, copy: [rsync, -a, "--files-from={files_from}", "{peer_host}:{src_root}/", "{dst_root}/"], timeout_min: 60}
`

const takesRetires = `  tiering:
    enabled: true
    fast_root: models
    cold_root: cold-models
    serve: [cold]
    accept_into:
      - {peer: store, from: [127.0.0.3], copy: [rsync, -a, "--files-from={files_from}", "{peer_host}:{src_root}/", "{dst_root}/"], stall_min: 5}
`

func TestTieringColdOnAPeer(t *testing.T) {
	c := load(t, tierDisk+coldOnPeer+tierPeers)
	if err := c.Policy().Disk.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := c.validateTierPeers(); err != nil {
		t.Fatal(err)
	}
	p, ok := c.Policy().Disk.Tier()
	if !ok || p.ColdPeer == nil || p.ColdPeer.Peer != "store" || p.ColdPeer.Root != "cold" || p.ColdPeer.Host != "10.9.0.1" || p.Cold.Path != "" {
		t.Fatalf("plan: %+v %v", p, ok)
	}
	// with tiering off the plan still resolves, for the preview
	c = load(t, tierDisk+strings.Replace(coldOnPeer, "enabled: true", "enabled: false", 1)+tierPeers)
	if p, ok := c.Policy().Disk.TierPlan(); !ok || p.ColdPeer == nil {
		t.Errorf("preview plan: %+v %v", p, ok)
	}
}

func TestTieringTakesRetires(t *testing.T) {
	c := load(t, tierDisk+takesRetires+tierPeers+"  accept_workers_from: [127.0.0.3]\n")
	if err := c.Policy().Disk.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := c.validateTierPeers(); err != nil {
		t.Fatal(err)
	}
	p, _ := c.Policy().Disk.Tier()
	if len(p.AcceptInto) != 1 || p.AcceptInto[0].Root != "fast" || p.AcceptInto[0].Host != "10.9.0.1" || p.AcceptInto[0].From[0] != "127.0.0.3" || p.AcceptInto[0].Stall().Minutes() != 5 {
		t.Errorf("accept_into: %+v", p.AcceptInto)
	}
}

func TestTieringColdPeerValidation(t *testing.T) {
	for name, tc := range map[string]struct{ tier, want string }{
		"both colds":        {"{enabled: true, fast_root: models, cold_root: cold-models, serve: [fast], cold: {peer: store, copy: [cp]}}", "cold_root and cold are both set"},
		"fast not served":   {"{enabled: true, fast_root: models, cold: {peer: store, copy: [cp]}}", "serve must include fast"},
		"serves cold":       {"{enabled: true, fast_root: models, serve: [fast, cold], cold: {peer: store, copy: [cp]}}", "no cold root to serve"},
		"mounts":            {"{enabled: true, fast_root: models, serve: [fast], mount_command: [mount], cold: {peer: store, copy: [cp]}}", "nothing is mounted here"},
		"no copy":           {"{enabled: true, fast_root: models, serve: [fast], cold: {peer: store}}", "disk.tiering.cold.copy"},
		"takes retires too": {"{enabled: true, fast_root: models, serve: [fast], cold: {peer: store, copy: [cp]}, accept_into: [{peer: plain, from: [127.0.0.3], copy: [cp]}]}", "takes no peer's retires"},
		"source repeats":    {"{enabled: true, fast_root: models, serve: [fast], cold: {peer: store, copy: [cp]}, sources: [{peer: store, root: cold, copy: [cp]}]}", "cold storage already"},
		"no from":           {"{enabled: true, fast_root: models, cold_root: cold-models, accept_into: [{peer: store, copy: [cp]}]}", "from"},
		"bad from":          {"{enabled: true, fast_root: models, cold_root: cold-models, accept_into: [{peer: store, from: [10.0.0.0/8], copy: [cp]}]}", "from"},
		"peer twice":        {"{enabled: true, fast_root: models, cold_root: cold-models, accept_into: [{peer: store, from: [127.0.0.3], copy: [cp]}, {peer: store, from: [127.0.0.4], copy: [cp]}]}", "listed twice"},
		"from shared":       {"{enabled: true, fast_root: models, cold_root: cold-models, accept_into: [{peer: store, from: [127.0.0.3], copy: [cp]}, {peer: plain, from: [127.0.0.3], copy: [cp]}]}", "also an address of store"},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, tierDisk+"  tiering: "+tc.tier+"\n"+tierPeers)
			err := c.Policy().Disk.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// The peers that tiering names are in peers.list; {peer_host} is the link and never the host of
// the url (a peer reached through a bridge has a loopback url); every from address is one that
// peers.accept_workers_from answers.
func TestTieringPeerChecks(t *testing.T) {
	for name, tc := range map[string]struct{ doc, want string }{
		"unknown cold peer":   {strings.Replace(coldOnPeer, "peer: store", "peer: nobody", 1) + tierPeers, `"nobody" is not a peer`},
		"peer_host, no link":  {strings.Replace(coldOnPeer, "peer: store", "peer: plain", 1) + tierPeers, "no link for \"plain\""},
		"source, no link":     {"  tiering: {enabled: true, fast_root: models, cold_root: cold-models, sources: [{peer: plain, root: cold, copy: [rsync, \"{peer_host}:{src_root}/\", \"{dst_root}/\"]}]}\n" + tierPeers, "sources[0].copy uses {peer_host}"},
		"from not accepted":   {takesRetires + tierPeers + "  accept_workers_from: [127.0.0.4]\n", "127.0.0.3 is not in peers.accept_workers_from"},
		"unknown accept peer": {strings.Replace(takesRetires, "peer: store", "peer: nobody", 1) + tierPeers + "  accept_workers_from: [127.0.0.3]\n", `"nobody" is not a peer`},
	} {
		t.Run(name, func(t *testing.T) {
			c := load(t, tierDisk+tc.doc)
			err := c.validateTierPeers()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	// a copy without {peer_host} needs no link
	c := load(t, tierDisk+"  tiering: {enabled: true, fast_root: models, cold_root: cold-models, sources: [{peer: plain, root: cold, copy: [cp, \"{unit}\"]}]}\n"+tierPeers)
	if err := c.validateTierPeers(); err != nil {
		t.Errorf("no {peer_host}: %v", err)
	}
}
