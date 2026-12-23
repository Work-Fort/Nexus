// SPDX-License-Identifier: Apache-2.0
package auth

import "testing"

const driveScopePolicy = `{
	"nexus": [
		{"principals": ["root"], "capabilities": ["*"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["open"], "capabilities": ["drive:create"]},
		{"principals": ["own"], "capabilities": ["drive:create"], "vm_scope": {"owner": "self"}},
		{"principals": ["tagged", "scoped-cert"], "capabilities": ["drive:create"], "vm_scope": {"tags": ["web"]}},
		{"principals": ["launcher"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}},
		{"principals": ["keeper"], "capabilities": ["drive:create"], "vm_scope": {"owner": "self"}},
		{"principals": ["keeper"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["db"]}},
		{"principals": ["wide"], "capabilities": ["drive:create"]},
		{"principals": ["wide"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["db"]}}
	]}`

func apiKey(subject string) Principal { return Principal{Subject: subject, AuthMethod: "apikey"} }

func TestDriveAccess(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, driveScopePolicy)
	peerCert := func(cn string) Principal {
		p, ok := ExtractMTLSPrincipal(reqWithLeaf(cn), nil)
		if !ok {
			t.Fatalf("certificate %q rejected", cn)
		}
		return p
	}
	type drive struct {
		owner string
		tags  []string
	}
	unowned := drive{}
	unownedTagged := drive{tags: []string{"web"}}
	blank := drive{owner: "  "}
	others := drive{owner: "else"}
	othersWeb := drive{owner: "else", tags: []string{"x", "web"}}

	for _, c := range []struct {
		name     string
		engine   *PolicyEngine
		p        Principal
		caps     []string
		operator bool
		allowed  []drive
		refused  []drive
	}{
		{name: "no policy", engine: nil, p: apiKey("anyone"), operator: true,
			allowed: []drive{unowned, others, othersWeb}},
		{name: "no nexus rules", engine: mustPolicy(t, `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}]}`),
			p: apiKey("anyone"), operator: true, allowed: []drive{unowned, others}},
		{name: "loopback", engine: pe, p: Principal{Subject: "loopback", AuthMethod: "loopback"}, operator: true,
			allowed: []drive{unowned, others}},
		{name: "api key named loopback", engine: pe, p: apiKey("loopback"),
			allowed: []drive{others}, refused: []drive{unowned}},
		{name: "peer token", engine: pe, p: Principal{Subject: "node-b", AuthMethod: "peer_token"}, operator: true,
			allowed: []drive{unowned, others}},
		{name: "peer certificate", engine: pe, p: peerCert("node-b"), operator: true,
			allowed: []drive{unowned, others}},
		{name: "certificate a scoped rule names", engine: pe, p: peerCert("scoped-cert"),
			allowed: []drive{othersWeb}, refused: []drive{unowned, others}},
		{name: "certificate without peer ID", engine: pe, p: Principal{Subject: "tagged", AuthMethod: "mtls"},
			allowed: []drive{othersWeb}, refused: []drive{unowned, others}},
		{name: "star", engine: pe, p: apiKey("root"), operator: true, allowed: []drive{unowned, blank, others}},
		{name: "node admin", engine: pe, p: apiKey("admin"), operator: true, allowed: []drive{unowned, blank, others}},
		{name: "unscoped rule", engine: pe, p: apiKey("open"),
			allowed: []drive{{owner: "open"}, others, othersWeb}, refused: []drive{unowned, unownedTagged, blank}},
		// Admitted by an acl rule, with no vm_scope: every owned drive.
		{name: "no nexus rule of its own", engine: pe, p: apiKey("stranger"),
			allowed: []drive{others}, refused: []drive{unowned}},
		{name: "owner self", engine: pe, p: apiKey("own"),
			allowed: []drive{{owner: "own"}, {owner: " own "}},
			refused: []drive{unowned, unownedTagged, blank, others, othersWeb}},
		{name: "tags", engine: pe, p: apiKey("tagged"),
			allowed: []drive{othersWeb, {owner: "tagged", tags: []string{"web"}}},
			refused: []drive{unowned, unownedTagged, others, {owner: "tagged"}, {owner: "tagged", tags: []string{"db"}}}},
		{name: "scoped without the capability", engine: pe, p: apiKey("launcher"),
			refused: []drive{unowned, {owner: "launcher"}, others, othersWeb}},
		{name: "scoped with the capability asked for", engine: pe, p: apiKey("launcher"), caps: []string{"drive:create", "vm:launch"},
			allowed: []drive{{owner: "launcher"}}, refused: []drive{unowned, others}},
		{name: "another capability's scope does not apply", engine: pe, p: apiKey("keeper"),
			allowed: []drive{{owner: "keeper"}}, refused: []drive{{owner: "else", tags: []string{"db"}}}},
		{name: "any of the capabilities", engine: pe, p: apiKey("keeper"), caps: []string{"drive:create", "vm:launch"},
			allowed: []drive{{owner: "keeper"}, {owner: "else", tags: []string{"db"}}},
			refused: []drive{others, {tags: []string{"db"}}}},
		{name: "unscoped capability beside a scoped one", engine: pe, p: apiKey("wide"),
			allowed: []drive{others}, refused: []drive{unowned}},
	} {
		caps := c.caps
		if caps == nil {
			caps = []string{"drive:create"}
		}
		a := c.engine.DriveAccess(c.p, caps...)
		if a.Operator() != c.operator || c.engine.IsDriveOperator(c.p) != c.operator {
			t.Errorf("%s: Operator = %v, IsDriveOperator = %v, want %v", c.name, a.Operator(), c.engine.IsDriveOperator(c.p), c.operator)
		}
		for _, d := range c.allowed {
			if !a.Allows(d.owner, d.tags) {
				t.Errorf("%s: drive of %q tagged %v refused", c.name, d.owner, d.tags)
			}
		}
		for _, d := range c.refused {
			if a.Allows(d.owner, d.tags) {
				t.Errorf("%s: drive of %q tagged %v allowed", c.name, d.owner, d.tags)
			}
		}
	}

	if (DriveAccess{}).Allows("someone", []string{"web"}) {
		t.Error("the zero value allows a drive")
	}
	if !AllDrives().Allows("", nil) || !AllDrives().Operator() {
		t.Error("AllDrives is not operator access")
	}
}

func TestCheckNewDrive(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, driveScopePolicy)
	for _, c := range []struct {
		name   string
		engine *PolicyEngine
		who    string
		owner  string
		tags   []string
		ok     bool
	}{
		{"no policy, anything", nil, "anyone", "", []string{"web"}, true},
		{"operator, no owner", pe, "root", "", nil, true},
		{"operator, protected tags", pe, "admin", "else", []string{"web", "db"}, true},
		{"unscoped, plain", pe, "open", "open", []string{"free"}, true},
		{"unscoped, other owner", pe, "open", "else", nil, true},
		{"unscoped, no owner", pe, "open", "", nil, false},
		{"unscoped, blank owner", pe, "open", " ", nil, false},
		// An unscoped drive:create rule covers every tag.
		{"unscoped, protected tag", pe, "open", "open", []string{"web"}, true},
		{"own, self", pe, "own", "own", []string{"free"}, true},
		{"own, other owner", pe, "own", "else", nil, false},
		{"own, no owner", pe, "own", "", nil, false},
		{"own, protected tag", pe, "own", "own", []string{"web"}, false},
		{"tagged, in scope", pe, "tagged", "tagged", []string{"web"}, true},
		{"tagged, other owner in scope by tag", pe, "tagged", "else", []string{"web"}, true},
		{"tagged, untagged", pe, "tagged", "tagged", nil, false},
		{"tagged, wrong tag", pe, "tagged", "tagged", []string{"free"}, false},
		{"tagged, extra protected tag", pe, "tagged", "tagged", []string{"web", "db"}, false},
		{"tagged, extra free tag", pe, "tagged", "tagged", []string{"web", "free"}, true},
		{"scoped without drive:create", pe, "launcher", "launcher", nil, false},
		{"protected tag of another capability's scope", pe, "keeper", "keeper", []string{"db"}, false},
	} {
		err := c.engine.CheckNewDrive(apiKey(c.who), c.owner, c.tags)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok %v", c.name, err, c.ok)
		}
	}
	if err := pe.CheckNewDrive(Principal{Subject: "loopback", AuthMethod: "loopback"}, "", nil); err != nil {
		t.Errorf("loopback: %v", err)
	}
}
