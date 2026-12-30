// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// The daemon's own export spec must be one the live verifier accepts, and read-only.
func TestKataVirtiofsExportsParse(t *testing.T) {
	specs := isolatedproto.VirtiofsExports("nexus-iso-1")
	if len(specs) != 1 {
		t.Fatalf("exports: %v", specs)
	}
	if _, err := vsockproof.ParseExportSpec(specs[0]); err != nil {
		t.Fatalf("%s: %v", specs[0], err)
	}
}

// Only a daemon that is not root uses the helpers, and it uses the system root only when it
// owns that directory.
func TestIsolatedPrivilegeFor(t *testing.T) {
	const personal = "/run/user/1000/nexus/netns/isolated"
	for name, c := range map[string]struct {
		uid      int
		root     string
		owns     bool
		wantRoot string
	}{
		"root":              {0, "", false, vsockproof.IsolatedNetNSRoot},
		"dedicated account": {971, "", true, vsockproof.IsolatedNetNSRoot},
		"personal install":  {1000, "", false, personal},
		"configured":        {1000, "/srv/netns", true, "/srv/netns"},
	} {
		p := isolatedPrivilegeFor(c.uid, c.root, "/n", "/v", func(string, int) bool { return c.owns })
		if p.netnsRoot != c.wantRoot || (p.netns == nil) != (c.uid == 0) || (p.listen() == nil) != (c.uid == 0) {
			t.Errorf("%s: %+v", name, p)
		}
		if c.uid == 0 {
			if err := p.check(t.Context()); err != nil {
				t.Errorf("root needs no helper: %v", err)
			}
			continue
		}
		if p.netns.Root != c.wantRoot || p.netns.Bin != "/n" || p.verify.Bin != "/v" {
			t.Errorf("%s: %+v", name, p.netns)
		}
		if err := p.check(t.Context()); err == nil {
			t.Errorf("%s: missing helpers passed the host check", name)
		}
	}
}
