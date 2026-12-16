// SPDX-License-Identifier: Apache-2.0
package auth

import "testing"

func TestJobScopeRejectedAtLoad(t *testing.T) {
	t.Parallel()
	rule := func(extra string) string {
		return `{"nexus": [{"principals": ["a"], "capabilities": ["build:submit", "vm:launch"], ` + extra + `}]}`
	}
	for _, extra := range []string{
		`"job_scope": {"build_profiles": ["render"]}`,
		`"job_scope": {"build_profiles": ["render", "app-2"]}, "vm_scope": {"owner": "self"}`,
	} {
		if _, err := ParsePolicy([]byte(rule(extra))); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
	bad := map[string]string{}
	for _, extra := range []string{
		`"job_scope": null`, `"job_scope": {}`, `"job_scope": []`, `"job_scope": "render"`, `"job_scope": true`,
		`"job_scope": {"build_profiles": []}`, `"job_scope": {"build_profiles": null}`, `"job_scope": {"build_profiles": "render"}`,
		`"job_scope": {"build_profiles": [""]}`, `"job_scope": {"build_profiles": [null]}`, `"job_scope": {"build_profiles": ["*"]}`,
		`"job_scope": {"build_profiles": ["render", "Has Space"]}`,
		`"job_scope": {"build_profile": ["render"]}`, `"job_scope": {"build_profiles": ["render"], "owner": "self"}`,
		`"job_scopes": {"build_profiles": ["render"]}`, `"jobscope": {"build_profiles": ["render"]}`, `"Job_Scope": {"build_profiles": ["render"]}`,
		`"limits": {"job_scope": {"build_profiles": ["render"]}}`,
		`"vm_scope": {"job_scope": {"build_profiles": ["render"]}}`,
		`"job_scope": {"build_profiles": ["render"]}, "job_scope": null`,
	} {
		bad[extra] = rule(extra)
	}
	scope := `"job_scope": {"build_profiles": ["render"]}`
	for _, caps := range []string{`"vm:launch"`, `"build:submit", "*"`, `"build:submit", "node:admin"`} {
		bad["scope on "+caps] = `{"nexus": [{"principals": ["a"], "capabilities": [` + caps + `], ` + scope + `}]}`
	}
	bad["scope in an acl"] = `{"acls": [{"action": "allow", "src": ["a"], "methods": ["*"], "paths": ["/*"], ` + scope + `}]}`
	bad["scope at the top"] = `{"nexus": [{"principals": ["a"], "capabilities": ["build:submit"]}], ` + scope + `}`
	for _, who := range []string{"*", "cluster:peers", "group:cluster:peers", "nodes", "group:nodes"} {
		bad["scope on "+who] = `{"groups": {"nodes": ["cluster:peers"]}, "nexus": [{"principals": ["a", "` + who + `"], "capabilities": ["build:submit"], ` + scope + `}]}`
	}
	for name, doc := range bad {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestJobAccessCombinesRules(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, `{
		"groups": {"team": ["grouped"]},
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}],
		"nexus": [
			{"principals": ["one", "two", "mixed", "admin", "star", "loopback", "node-s", "team"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["a"]}},
			{"principals": ["two"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["b"]}},
			{"principals": ["one"], "capabilities": ["vm:launch"]},
			{"principals": ["mixed"], "capabilities": ["build:submit"], "vm_scope": {"owner": "self"}},
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["star"], "capabilities": ["*"]},
			{"principals": ["vm-node"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}},
			{"principals": ["plain"], "capabilities": ["build:submit"]}
		]}`)
	for _, c := range []struct {
		who, owner, profile string
		want                bool
	}{
		{"one", "one", "a", true},
		{"one", "one", "b", false},
		{"one", "two", "a", false},
		{"one", "one", "", false},
		{"two", "two", "a", true},
		{"two", "two", "b", true},
		{"two", "two", "c", false},
		{"grouped", "grouped", "a", true},
		{"grouped", "one", "a", false},
		{"mixed", "x", "z", true}, // a rule without a job_scope grants it
		{"admin", "x", "", true},
		{"star", "x", "", true},
		{"plain", "x", "", true},
		{"stranger", "x", "", true}, // admitted by the acl rule
	} {
		if got := pe.JobAccess(Principal{Subject: c.who, AuthMethod: "apikey"}).Allows(c.owner, c.profile); got != c.want {
			t.Errorf("%s on a job of %q with profile %q = %v, want %v", c.who, c.owner, c.profile, got, c.want)
		}
	}

	peer := func(cn string) Principal {
		return Principal{Subject: cn, PeerID: cn, AuthMethod: "mtls", Groups: []string{groupClusterPeers}}
	}
	for name, c := range map[string]struct {
		p    Principal
		want bool
	}{
		"loopback":                  {Principal{Subject: "loopback", AuthMethod: "loopback"}, true},
		"key named for it":          {Principal{Subject: "loopback", AuthMethod: "apikey"}, false},
		"peer token":                {Principal{Subject: "one", AuthMethod: "peer_token"}, true},
		"peer certificate":          {peer("node-b"), true},
		"peer with a job_scope":     {peer("node-s"), false},
		"peer with only a vm_scope": {peer("vm-node"), true},
		"agent certificate":         {Principal{Subject: "one", AuthMethod: "mtls"}, false},
	} {
		if got := pe.JobAccess(c.p).All(); got != c.want {
			t.Errorf("%s: unlimited = %v, want %v", name, got, c.want)
		}
	}
	if pe.JobAccess(Principal{Email: "grouped", AuthMethod: "oidc"}).Allows("", "a") {
		t.Error("a caller without a subject owns jobs without an owner")
	}
	var none *PolicyEngine
	if !none.JobAccess(Principal{Subject: "one"}).All() {
		t.Error("no policy limits jobs")
	}
	// A job_scope leaves the rule's other capabilities alone.
	both := mustPolicy(t, `{"nexus": [{"principals": ["a"], "capabilities": ["build:submit", "vm:launch"], "job_scope": {"build_profiles": ["x"]}}]}`)
	if !both.VMActionAccess(Principal{Subject: "a", AuthMethod: "apikey"}, "vm:launch").All() {
		t.Error("a job_scope limits VMs")
	}
}
