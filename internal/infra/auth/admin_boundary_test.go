// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// mustAllowDelegated fails unless newRaw is a valid policy that differs from oldRaw and that a
// delegated admin (opsbot) may replace it with.
func mustAllowDelegated(t *testing.T, name, oldRaw, newRaw string) {
	t.Helper()
	if oldRaw == newRaw {
		t.Errorf("%s: the edit changed nothing", name)
	}
	if _, err := ParsePolicy([]byte(newRaw)); err != nil {
		t.Errorf("%s: invalid policy: %v", name, err)
	}
	if err := CheckDelegatedPolicyChange([]byte(oldRaw), []byte(newRaw), nil, []string{"opsbot"}); err != nil {
		t.Errorf("%s: refused: %v", name, err)
	}
}

// boundaryPolicy has a super-admin by "*" (kaz, through a group), one by policy:admin (root2),
// delegated admins and ordinary principals. outer lists the super-admin group.
const boundaryPolicy = `{
	"groups": {
		"root":   ["kaz"],
		"outer":  ["group:root", "guest"],
		"ops":    ["opsbot"],
		"agents": ["builder"],
	},
	"acls": [{"action": "deny", "src": ["stranger"], "methods": ["*"], "paths": ["*"]}],
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["root2"], "capabilities": ["policy:admin"]},
		{"principals": ["root2"], "capabilities": ["vm:read"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate"]},
		{"principals": ["group:agents"], "vm_scope": {"tags": ["ci"]}, "capabilities": ["vm:launch"], "limits": {"max_vms": 2}},
	],
	"tests": [{"principal": "builder", "deny": ["node:admin"]}],
}`

// The only thing a delegated admin may not do is grant, change or revoke super-admin rights.
func TestAdminVsSuperAdminBoundary(t *testing.T) {
	t.Parallel()
	edit := func(old, new string) string {
		t.Helper()
		if strings.Count(boundaryPolicy, old) != 1 {
			t.Fatalf("edit target %q not exactly once in the policy", old)
		}
		return strings.Replace(boundaryPolicy, old, new, 1)
	}
	refuse := func(t *testing.T, name, oldRaw, newRaw string, bootstrap ...string) {
		t.Helper()
		if oldRaw == newRaw {
			t.Errorf("%s: the edit changed nothing", name)
		}
		if _, err := ParsePolicy([]byte(newRaw)); err != nil {
			t.Errorf("%s: invalid policy: %v", name, err)
		}
		if err := CheckDelegatedPolicyChange([]byte(oldRaw), []byte(newRaw), bootstrap, []string{"opsbot"}); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}

	t.Run("every other capability is delegated", func(t *testing.T) {
		caps := append(KnownCapabilities(), "job:submit:project:foo", "job:read:project:foo", "job:read:team:bar")
		for _, c := range caps {
			if c == "*" || c == CapPolicyAdmin {
				continue
			}
			rule := func(principals, extra string) string {
				return edit(`"nexus": [`, `"nexus": [{"principals": [`+principals+`], "capabilities": ["`+c+`"]`+extra+`},`)
			}
			plain := rule(`"holder"`, ``)
			mustAllowDelegated(t, "grant "+c, boundaryPolicy, plain)
			mustAllowDelegated(t, "grant to itself "+c, boundaryPolicy, rule(`"opsbot"`, ``))
			mustAllowDelegated(t, "grant to everyone "+c, boundaryPolicy, rule(`"*"`, ``))
			mustAllowDelegated(t, "widen holders of "+c, plain, rule(`"holder", "group:agents"`, ``))
			mustAllowDelegated(t, "revoke "+c, plain, boundaryPolicy)
			if c != CapNodeAdmin { // a vm_scope can't limit node:admin
				scoped := rule(`"holder"`, `, "vm_scope": {"owner": "self"}`)
				mustAllowDelegated(t, "grant scoped "+c, boundaryPolicy, scoped)
				mustAllowDelegated(t, "drop the scope of "+c, scoped, plain)
			}
			pe, err := ParsePolicy([]byte(plain))
			if err != nil {
				t.Fatal(err)
			}
			a := &AdminAuthority{Policy: func() *PolicyEngine { return pe }}
			if a.IsProtectedIdentity("holder") {
				t.Errorf("a holder of %s counts as a super-admin", c)
			}
		}
	})

	t.Run("other policy sections are delegated", func(t *testing.T) {
		for name, n := range map[string]string{
			"widen a vm_scope":      edit(`{"tags": ["ci"]}`, `{"tags": ["ci", "prod"], "owner": "self"}`),
			"drop a vm_scope":       edit(`"vm_scope": {"tags": ["ci"]}, `, ``),
			"widen limits":          edit(`{"max_vms": 2}`, `{"max_vms": 9, "job_device_classes": ["gpu"], "allow_do_not_reap": true}`),
			"drop limits":           edit(`, "limits": {"max_vms": 2}`, ``),
			"allow_root on":         edit(`{"max_vms": 2}`, `{"max_vms": 2, "allow_root": true}`),
			"remove a test":         edit(`{"principal": "builder", "deny": ["node:admin"]}`, ``),
			"change a test":         edit(`"deny": ["node:admin"]`, `"deny": ["vm:exec"]`),
			"edit acls":             edit(`"src": ["stranger"]`, `"src": ["stranger", "other"]`),
			"remove acls":           edit(`{"action": "deny", "src": ["stranger"], "methods": ["*"], "paths": ["*"]}`, ``),
			"join an ordinary":      edit(`"agents": ["builder"]`, `"agents": ["builder", "opsbot"]`),
			"add a delegated admin": edit(`"ops":    ["opsbot"]`, `"ops":    ["opsbot", "opsbot2"]`),
			"drop its own tier":     edit(`{"principals": ["group:ops"], "capabilities": ["policy:delegate"]},`, ``),
		} {
			mustAllowDelegated(t, name, boundaryPolicy, n)
		}
	})

	t.Run("super-admin rights are not", func(t *testing.T) {
		for name, n := range map[string]string{
			"grant *":                 edit(`["policy:delegate"]`, `["policy:delegate", "*"]`),
			"grant policy:admin":      edit(`["policy:delegate"]`, `["policy:admin"]`),
			"grant to everyone":       edit(`"nexus": [`, `"nexus": [{"principals": ["*"], "capabilities": ["policy:admin"]},`),
			"revoke *":                edit(`{"principals": ["group:root"], "capabilities": ["*"]},`, ``),
			"revoke policy:admin":     edit(`{"principals": ["root2"], "capabilities": ["policy:admin"]},`, ``),
			"modify a super rule":     edit(`["policy:admin"]`, `["policy:admin", "vm:read"]`),
			"limit a super rule":      edit(`"capabilities": ["*"]`, `"capabilities": ["*"], "limits": {"max_vms": 1}`),
			"add a super principal":   edit(`["root2"], "capabilities": ["policy:admin"]`, `["root2", "opsbot"], "capabilities": ["policy:admin"]`),
			"join a super group":      edit(`["kaz"]`, `["kaz", "opsbot"]`),
			"leave a super group":     edit(`["kaz"]`, `["nobody"]`),
			"respell a super group":   edit(`"agents": ["builder"],`, `"agents": ["builder"], "group:group:root": ["opsbot"],`),
			"group around a super":    edit(`"outer":  ["group:root", "guest"]`, `"outer":  ["group:root"]`),
			"super into a group":      edit(`["builder"]`, `["builder", "root2"]`),
			"group named as a super":  edit(`"agents": ["builder"],`, `"agents": ["builder"], "root2": ["opsbot"],`),
			"new rule naming a super": edit(`"nexus": [`, `"nexus": [{"principals": ["kaz"], "capabilities": ["vm:read"]},`),
			"change a super's rule":   edit(`["root2"], "capabilities": ["vm:read"]`, `["root2"], "capabilities": ["vm:logs"]`),
			"remove a super's rule":   edit(`{"principals": ["root2"], "capabilities": ["vm:read"]},`, ``),
		} {
			refuse(t, name, boundaryPolicy, n)
		}
		refuse(t, "rule naming a bootstrap admin", boundaryPolicy, edit(`"nexus": [`, `"nexus": [{"principals": ["breakglass"], "capabilities": ["vm:read"]},`), "breakglass")
		refuse(t, "bootstrap admin into a group", boundaryPolicy, edit(`["builder"]`, `["builder", "breakglass"]`), "breakglass")
		refuse(t, "bootstrap admin group", boundaryPolicy, edit(`"agents": ["builder"],`, `"agents": ["builder"], "tokenadmins": ["opsbot"],`), "group:tokenadmins")
	})

	t.Run("acl-only policies", func(t *testing.T) {
		const allow = `"acls": [{"action": "allow", "src": ["opsbot"], "methods": ["*"], "paths": ["*"]}]`
		const nexus = `"nexus": [{"principals": ["opsbot"], "capabilities": ["policy:delegate"]}]`
		both, aclOnly := `{`+allow+`, `+nexus+`}`, `{`+allow+`}`
		// harmless beside nexus rules ...
		mustAllowDelegated(t, "add an allow-all acl", `{`+nexus+`}`, both)
		pe, err := ParsePolicy([]byte(aclOnly))
		if err != nil {
			t.Fatal(err)
		}
		a := &AdminAuthority{Policy: func() *PolicyEngine { return pe }}
		if got := a.Tier(Principal{Subject: "opsbot", AuthMethod: "apikey"}, true); got != TierSuper {
			t.Fatalf("tier under the acl-only policy = %v; the refusals below guard nothing", got)
		}
		// ... but not once the nexus rules go, in one step or two
		refuse(t, "drop nexus, acls unchanged", both, aclOnly)
		refuse(t, "drop nexus, add acls", `{`+nexus+`}`, aclOnly)
		refuse(t, "seed an acl-only policy", ``, aclOnly)
		refuse(t, "change the acls of an acl-only policy", aclOnly, strings.Replace(aclOnly, `["opsbot"]`, `["opsbot", "x"]`, 1))
		refuse(t, "add nexus to an acl-only policy", aclOnly, both)
	})

	t.Run("seeding", func(t *testing.T) {
		const agents = `{"groups": {"agents": ["builder"]}, "nexus": [{"principals": ["group:agents"], "capabilities": ["node:admin"]}]}`
		mustAllowDelegated(t, "no super-admin rules", ``, agents)
		refuse(t, "with super-admin rules", ``, boundaryPolicy)
		refuse(t, "naming a bootstrap admin", ``, agents, "builder")
	})
}

func TestCapabilityCatalog(t *testing.T) {
	t.Parallel()
	known := KnownCapabilities()
	if known[0] != "*" || !slices.IsSorted(known[1:]) || len(slices.Compact(slices.Clone(known))) != len(known) {
		t.Errorf("KnownCapabilities = %v, want \"*\", then sorted without repeats", known)
	}
	for _, c := range []string{"policy:admin", "policy:delegate", "key:admin", "admin:keys", "node:admin", "node:operate",
		"vm:privileged", "vm:nested-containers", "vm:launch", "vm:exec", "vm:delete", "vm:logs", "vm:read", "vm:metrics", "vm:preview",
		"build:submit", "build:profile", "drive:create", "drive:snapshot-admin", "host-share:attach", "image:import",
		"device:use", "device:delegate", "device:attach", "job:read_all", "job:delegated_read", "job:assert_project"} {
		if !slices.Contains(known, c) {
			t.Errorf("KnownCapabilities lacks %s", c)
		}
	}
	for _, c := range known {
		if want := c == "*" || c == CapPolicyAdmin; IsProtectedCapability(c) != want {
			t.Errorf("IsProtectedCapability(%s) = %v, want %v", c, !want, want)
		}
	}
	if got := ProtectedCapabilities(); len(got) != 0 {
		t.Errorf("ProtectedCapabilities = %v, want none", got)
	}
}

func TestAdminCallerNames(t *testing.T) {
	t.Parallel()
	agent := AdminCallerNames(Principal{Subject: "opsbot", AuthMethod: "apikey", Groups: []string{"squad"}})
	if !slices.Contains(agent, "opsbot") || !slices.Contains(agent, "group:squad") {
		t.Errorf("agent caller names = %v", agent)
	}
	person := AdminCallerNames(Principal{Subject: "abc", AuthMethod: "oidc", Email: "a@example.com"})
	if !slices.Contains(person, "oidc:abc") || !slices.Contains(person, "a@example.com") {
		t.Errorf("person caller names = %v", person)
	}
}
