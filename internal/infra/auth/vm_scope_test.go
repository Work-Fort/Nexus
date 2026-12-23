// SPDX-License-Identifier: Apache-2.0
package auth

import "testing"

func TestVMScopeRejectedAtLoad(t *testing.T) {
	t.Parallel()
	rule := func(extra string) string {
		return `{"nexus": [{"principals": ["a"], "capabilities": ["vm:launch"], ` + extra + `}]}`
	}
	for _, extra := range []string{
		`"vm_scope": {"tags": ["agent"]}`,
		`"vm_scope": {"owner": "self"}`,
		`"vm_scope": {"tags": ["agent", "web"], "owner": "self"}`,
		`"limits": {"max_vms": 1}`,
	} {
		if _, err := ParsePolicy([]byte(rule(extra))); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
	bad := map[string]string{}
	for _, extra := range []string{
		`"vm_scope": null`, `"vm_scope": {}`, `"vm_scope": []`, `"vm_scope": "agent"`, `"vm_scope": true`,
		`"vm_scope": {"tags": []}`, `"vm_scope": {"tags": null}`, `"vm_scope": {"tags": [""]}`,
		`"vm_scope": {"tags": "agent"}`, `"vm_scope": {"tags": ["has space"]}`, `"vm_scope": {"tags": ["*"]}`,
		`"vm_scope": {"owner": ""}`, `"vm_scope": {"owner": null}`, `"vm_scope": {"owner": "someone"}`,
		`"vm_scope": {"tags": ["agent"], "owner": "other"}`,
		`"vm_scope": {"tags": ["agent"], "name_prefix": "x"}`, `"vm_scope": {"tag": ["agent"]}`,
		`"vm_scopes": {"tags": ["agent"]}`, `"vmscope": {"tags": ["agent"]}`, `"VM_Scope": {"tags": ["agent"]}`,
		`"limits": {"vm_scope": {"tags": ["agent"]}}`,
		`"vm_scope": {"tags": ["agent"]}, "vm_scope": null`,
	} {
		bad[extra] = rule(extra)
	}
	for _, c := range []string{"*", "node:admin"} {
		bad["scope on "+c] = `{"nexus": [{"principals": ["a"], "capabilities": ["vm:exec", "` + c + `"], "vm_scope": {"owner": "self"}}]}`
	}
	bad["scope in an acl"] = `{"acls": [{"action": "allow", "src": ["a"], "methods": ["*"], "paths": ["/*"], "vm_scope": {"owner": "self"}}]}`
	// These match every cluster peer, and would limit what hosts forward.
	for _, who := range []string{"*", "cluster:peers", "group:cluster:peers", "nodes", "group:nodes"} {
		bad["scope on "+who] = `{"groups": {"nodes": ["cluster:peers"]}, "nexus": [{"principals": ["a", "` + who + `"], "capabilities": ["vm:exec"], "vm_scope": {"owner": "self"}}]}`
	}
	for name, doc := range bad {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustPolicy(t *testing.T, doc string) *PolicyEngine {
	t.Helper()
	pe, err := ParsePolicy([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

func TestVMAccessCombinesRules(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, `{
		"groups": {"team": ["grouped"]},
		"nexus": [
			{"principals": ["two"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["a"]}},
			{"principals": ["two"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}},
			{"principals": ["two"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["b"]}},
			{"principals": ["mixed"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["a"]}},
			{"principals": ["mixed"], "capabilities": ["vm:launch"]},
			{"principals": ["mixed"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["b"]}},
			{"principals": ["admin"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["a"]}},
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["group:team"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["a"]}},
			{"principals": ["plain"], "capabilities": ["vm:launch"]}
		]}`)
	for _, c := range []struct {
		who, capability, owner, tag string
		want                        bool
	}{
		{"two", "vm:launch", "x", "a", true},
		{"two", "vm:launch", "two", "z", true},
		{"two", "vm:launch", "x", "b", false}, // vm:exec's scope
		{"two", "vm:exec", "x", "b", true},
		{"two", "vm:exec", "two", "a", false}, // vm:launch's scopes
		{"two", "vm:delete", "two", "a", false},
		{"two", "vm:launch", "", "z", false},
		{"mixed", "vm:launch", "x", "z", true}, // the rule without a scope wins
		{"mixed", "vm:exec", "x", "z", false},  // but only for its capability
		{"mixed", "vm:delete", "x", "a", false},
		{"admin", "vm:delete", "x", "z", true},
		{"grouped", "vm:launch", "x", "a", true},
		{"grouped", "vm:launch", "x", "z", false},
		{"plain", "vm:launch", "x", "z", true},
		{"plain", "vm:exec", "x", "z", true},    // admitted by an acl rule
		{"stranger", "vm:exec", "x", "z", true}, // likewise
	} {
		p := Principal{Subject: c.who, AuthMethod: "apikey"}
		if got := pe.VMActionAccess(p, c.capability).Allows(c.owner, []string{c.tag}); got != c.want {
			t.Errorf("%s %s on a VM of %q tagged %q = %v, want %v", c.who, c.capability, c.owner, c.tag, got, c.want)
		}
	}

	// Reading env and logs needs a nexus rule.
	for who, want := range map[string]bool{"plain": true, "admin": true, "stranger": false} {
		if got := pe.VMSecretAccess(Principal{Subject: who, AuthMethod: "apikey"}).All(); got != want {
			t.Errorf("%s reads all secrets = %v, want %v", who, got, want)
		}
	}
	// A caller without a subject does not own the VMs without an owner.
	own := mustPolicy(t, `{"groups": {"team": ["a@example.com"]}, "nexus": [{"principals": ["team"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}}]}`)
	if own.VMActionAccess(Principal{Email: "a@example.com", AuthMethod: "oidc"}, "vm:launch").Allows("", nil) {
		t.Error("a caller without a subject owns VMs without an owner")
	}
}

func TestVMScopeExemptions(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, `{
		"groups": {"team": ["grouped"]},
		"nexus": [
			{"principals": ["n", "peer", "loopback", "group:team"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["a"]}},
			{"principals": ["peer:prefixed"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["a"]}},
			{"principals": ["cluster:peers"], "capabilities": ["build:submit"]}
		]}`)
	peerCert := func(cn string) Principal {
		p, ok := ExtractMTLSPrincipal(reqWithLeaf(cn), nil)
		if !ok {
			t.Fatalf("certificate %q rejected", cn)
		}
		return p
	}
	for name, c := range map[string]struct {
		p    Principal
		want bool
	}{
		"loopback":          {Principal{Subject: "loopback", AuthMethod: "loopback"}, true},
		"peer token":        {Principal{Subject: "peer", AuthMethod: "peer_token"}, true},
		"peer certificate":  {peerCert("node-b"), true},
		"scoped by name":    {peerCert("n"), false},
		"scoped by peer ID": {peerCert("prefixed"), false},
		"scoped by group":   {peerCert("grouped"), false},
		"agent certificate": {Principal{Subject: "n", AuthMethod: "mtls"}, false},
		"key":               {Principal{Subject: "n", AuthMethod: "apikey"}, false},
		"key named for it":  {Principal{Subject: "loopback", AuthMethod: "apikey"}, false},
	} {
		if got := pe.VMActionAccess(c.p, "vm:launch").All() && pe.VMSecretAccess(c.p).All(); got != c.want {
			t.Errorf("%s: exempt = %v, want %v", name, got, c.want)
		}
	}
	for name, pe := range map[string]*PolicyEngine{
		"no policy": nil,
		"acls only": mustPolicy(t, `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}]}`),
	} {
		p := Principal{Subject: "n", AuthMethod: "apikey"}
		if !pe.VMSecretAccess(p).All() || pe.CheckNewVM(p, "n", nil) != nil || pe.CheckTagChange(p, nil, []string{"a"}) != nil {
			t.Errorf("%s: limits VMs", name)
		}
	}
}

// vm:logs reads the logs of the VMs its rule covers, and grants nothing else.
func TestVMLogsRight(t *testing.T) {
	pe := mustPolicy(t, `{"nexus": [
		{"principals": ["reader"], "capabilities": ["vm:logs"], "vm_scope": {"tags": ["web"]}},
		{"principals": ["runner"], "capabilities": ["vm:exec"]}]}`)
	reader := Principal{Subject: "reader", AuthMethod: "apikey"}
	runner := Principal{Subject: "runner", AuthMethod: "apikey"}
	if !pe.VMLogAccess(reader).Allows("x", []string{"web"}) || pe.VMLogAccess(reader).Allows("x", []string{"db"}) {
		t.Error("vm:logs does not follow its vm_scope")
	}
	if pe.VMSecretAccess(reader).Allows("x", []string{"web"}) {
		t.Error("vm:logs grants the environment")
	}
	for _, c := range []string{"vm:exec", "vm:launch", "vm:delete"} {
		if pe.VMGrantedAccess(reader, c).Allows("x", []string{"web"}) {
			t.Errorf("vm:logs grants %s", c)
		}
	}
	if !pe.VMLogAccess(runner).All() || !pe.VMActionAccess(runner, "vm:exec").All() {
		t.Error("vm:exec no longer reads logs or runs commands")
	}
}
