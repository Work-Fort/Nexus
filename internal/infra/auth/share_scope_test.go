// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestShareScopeRejectedAtLoad(t *testing.T) {
	t.Parallel()
	rule := func(extra string) string {
		return `{"nexus": [{"principals": ["a"], "capabilities": ["vm:launch", "host-share:attach"], ` + extra + `}]}`
	}
	for _, extra := range []string{
		`"share_scope": {"shares": ["accounts"]}`,
		`"share_scope": {"shares": ["accounts/team-a", "team-a-cache", "accounts/team-a/sub.dir"]}`,
		`"share_scope": {"shares": ["cache"]}, "vm_scope": {"owner": "self"}`,
	} {
		if _, err := ParsePolicy([]byte(rule(extra))); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
	bad := map[string]string{}
	for _, extra := range []string{
		`"share_scope": null`, `"share_scope": {}`, `"share_scope": []`, `"share_scope": "accounts"`, `"share_scope": true`,
		`"share_scope": {"shares": []}`, `"share_scope": {"shares": null}`, `"share_scope": {"shares": "accounts"}`,
		`"share_scope": {"shares": [""]}`, `"share_scope": {"shares": [null]}`, `"share_scope": {"shares": ["*"]}`,
		`"share_scope": {"shares": ["accounts/"]}`, `"share_scope": {"shares": ["/accounts"]}`,
		`"share_scope": {"shares": ["accounts//a"]}`, `"share_scope": {"shares": ["accounts/../etc"]}`,
		`"share_scope": {"shares": ["accounts/."]}`, `"share_scope": {"shares": ["has space"]}`,
		`"share_scope": {"share": ["accounts"]}`, `"share_scope": {"shares": ["accounts"], "owner": "self"}`,
		`"share_scopes": {"shares": ["accounts"]}`, `"sharescope": {"shares": ["accounts"]}`, `"Share_Scope": {"shares": ["accounts"]}`,
		`"limits": {"share_scope": {"shares": ["accounts"]}}`,
		`"vm_scope": {"share_scope": {"shares": ["accounts"]}}`,
		`"share_scope": {"shares": ["accounts"]}, "share_scope": null`,
	} {
		bad[extra] = rule(extra)
	}
	scope := `"share_scope": {"shares": ["accounts"]}`
	for _, caps := range []string{`"vm:launch"`, `"host-share:attach", "*"`, `"host-share:attach", "node:admin"`} {
		bad["scope on "+caps] = `{"nexus": [{"principals": ["a"], "capabilities": [` + caps + `], ` + scope + `}]}`
	}
	bad["scope in an acl"] = `{"acls": [{"action": "allow", "src": ["a"], "methods": ["*"], "paths": ["/*"], ` + scope + `}]}`
	bad["scope at the top"] = `{"nexus": [{"principals": ["a"], "capabilities": ["host-share:attach"]}], ` + scope + `}`
	for _, who := range []string{"*", "cluster:peers", "group:cluster:peers", "nodes", "group:nodes"} {
		bad["scope on "+who] = `{"groups": {"nodes": ["cluster:peers"]}, "nexus": [{"principals": ["a", "` + who + `"], "capabilities": ["host-share:attach"], ` + scope + `}]}`
	}
	for name, doc := range bad {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const sharePolicy = `{
	"groups": {"team-a": ["alice", "a-bot"], "ops": ["olga"]},
	"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}],
	"nexus": [
		{"principals": ["group:team-a"], "capabilities": ["vm:launch", "host-share:attach"], "share_scope": {"shares": ["accounts/team-a", "team-a-cache"]}},
		{"principals": ["alice", "node-s"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["models/llm/big"]}},
		{"principals": ["group:ops"], "capabilities": ["host-share:attach"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["star"], "capabilities": ["*"]},
		{"principals": ["launcher"], "capabilities": ["vm:launch"]},
		{"principals": ["claimed"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["claimed-share"]}}
	]
}`

func TestHostShareAccessMatching(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, sharePolicy)
	key := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	for _, c := range []struct {
		p     Principal
		entry string
		want  bool
	}{
		{key("alice"), "accounts/team-a", true},
		{key("alice"), "accounts/team-a/deep/er", true},
		{key("alice"), "accounts/team-ab", false}, // segment boundary
		{key("alice"), "accounts", false},         // the root is not below the grant
		{key("alice"), "accounts/team-b", false},
		{key("alice"), "team-a-cache", true},
		{key("alice"), "team-a-cache/any/sub", true}, // a share grant covers every subpath
		{key("alice"), "team-a-cachex", false},
		{key("alice"), "models/llm/big", true}, // union with her own rule
		{key("alice"), "models/llm", false},
		{key("alice"), "accounts/team-a/../team-b", false},
		{key("alice"), "accounts//team-a", false},
		{key("alice"), "", false},
		{key("a-bot"), "team-a-cache", true},
		{key("a-bot"), "models/llm/big", false},
		{key("olga"), "anything/at/all", true}, // unscoped grant
		{key("admin"), "accounts", true},
		{key("star"), "accounts", true},
		{key("launcher"), "accounts", false}, // vm:launch alone does not attach restricted shares
		{key("stranger"), "accounts", false}, // an acl rule grants nothing here
		{Principal{Subject: "x", AuthMethod: "oidc", Groups: []string{"team-a"}}, "accounts/team-a", true},    // credential group
		{Principal{Subject: "x", AuthMethod: "oidc", Groups: []string{"group:ops"}}, "accounts/team-b", true}, // credential group
		{Principal{Subject: "loopback", AuthMethod: "loopback"}, "accounts", true},
		{Principal{Subject: "loopback", AuthMethod: "apikey"}, "accounts", false},
		{Principal{Subject: "x", AuthMethod: "peer_token"}, "accounts", true},
		{Principal{Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls", Groups: []string{groupClusterPeers}}, "accounts", true},
		{Principal{Subject: "node-s", PeerID: "node-s", AuthMethod: "mtls", Groups: []string{groupClusterPeers}}, "accounts", false}, // a peer with a share_scope
		{Principal{Subject: "node-s", PeerID: "node-s", AuthMethod: "mtls", Groups: []string{groupClusterPeers}}, "models/llm/big/x", true},
		{Principal{Subject: "alice", AuthMethod: "mtls"}, "accounts", false}, // agent certificate
	} {
		if got := pe.HostShareAccess(c.p).Allows(c.entry); got != c.want {
			t.Errorf("%s (%s) attaching %q = %v, want %v", c.p.Subject, c.p.AuthMethod, c.entry, got, c.want)
		}
	}
	if got := pe.HostShareAccess(key("alice")).Shares(); got != "accounts/team-a, models/llm/big, team-a-cache" {
		t.Errorf("Shares() = %q", got)
	}
	if pe.HostShareAccess(key("alice")).All() || !pe.HostShareAccess(key("olga")).All() {
		t.Error("All() misclassified")
	}
	if (HostShareAccess{}).Allows("accounts") {
		t.Error("the zero value allows a share")
	}

	var none *PolicyEngine
	if !none.HostShareAccess(key("alice")).All() || !none.HostShareAccessForOwner("alice").All() {
		t.Error("no policy limits host shares")
	}
	aclOnly := mustPolicy(t, `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}]}`)
	if !aclOnly.HostShareAccess(key("alice")).All() || !aclOnly.HostShareAccessForOwner("alice").All() {
		t.Error("a policy without nexus rules limits host shares")
	}
	// A share_scope leaves the rule's other capabilities alone.
	if !pe.VMActionAccess(key("alice"), "vm:launch").All() {
		t.Error("a share_scope limits VMs")
	}
}

func TestHostShareAccessForOwner(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, sharePolicy)
	for _, c := range []struct {
		owner, entry string
		want         bool
	}{
		{"alice", "accounts/team-a", true}, // policy group by name
		{"alice", "models/llm/big", true},  // subject
		{"alice", "accounts/team-b", false},
		{"olga", "anything", true},
		{"admin", "anything", true},
		{"stranger", "accounts", false},
		{"x", "accounts/team-a", false}, // credential groups are not known by name
		{"loopback", "accounts", false}, // the name alone is not the local host
		{"node-b", "accounts", false},   // nor a cluster peer
		{"", "accounts", true},          // a VM without an owner is exempt
		{"  ", "accounts", true},
	} {
		if got := pe.HostShareAccessForOwner(c.owner).Allows(c.entry); got != c.want {
			t.Errorf("owner %q attaching %q = %v, want %v", c.owner, c.entry, got, c.want)
		}
	}
}

func TestDelegatedShareAttachChangesAreSuperTier(t *testing.T) {
	t.Parallel()
	base := strings.Replace(tierPolicy, `"agents": ["builder"],`, `"agents": ["builder"], "sharers": ["s1", "group:inner"], "inner": ["s2"], "other": ["s1"],`, 1)
	base = strings.Replace(base, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},`,
		`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}, {"principals": ["group:sharers"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["accounts/a"]}},`, 1)
	if _, err := ParsePolicy([]byte(base)); err != nil {
		t.Fatal(err)
	}
	edit := func(old, new string) string {
		if !strings.Contains(base, old) {
			t.Fatalf("edit target %q not in policy", old)
		}
		return strings.Replace(base, old, new, 1)
	}
	for name, n := range map[string]string{
		"ordinary rule":          edit(`"capabilities": ["vm:launch"]},`, `"capabilities": ["vm:launch", "vm:exec"]},`),
		"ordinary group":         edit(`"agents": ["builder"]`, `"agents": ["builder", "tester"]`),
		"group listing a sharer": edit(`"other": ["s1"]`, `"other": ["s1", "s9"]`),
	} {
		if err := CheckDelegatedPolicyChange([]byte(base), []byte(n), nil, nil); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, n := range map[string]string{
		"add attach to a rule":  edit(`"capabilities": ["vm:launch"]},`, `"capabilities": ["vm:launch", "host-share:attach"]},`),
		"add a scoped rule":     edit(`"nexus": [`, `"nexus": [{"principals": ["builder"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["x"]}},`),
		"widen a scope":         edit(`["accounts/a"]`, `["accounts"]`),
		"drop a scope":          edit(`, "share_scope": {"shares": ["accounts/a"]}`, ``),
		"remove the rule":       edit(`, {"principals": ["group:sharers"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["accounts/a"]}}`, ``),
		"change its principals": edit(`["group:sharers"]`, `["group:sharers", "builder"]`),
		"join the group":        edit(`"sharers": ["s1", "group:inner"]`, `"sharers": ["s1", "group:inner", "builder"]`),
		"join a nested group":   edit(`"inner": ["s2"]`, `"inner": ["s2", "builder"]`),
		"delete the group":      edit(`"sharers": ["s1", "group:inner"], `, ``),
		"padded group key":      edit(`"other": ["s1"],`, `"other": ["s1"], "sharers ": ["builder"],`),
	} {
		if err := CheckDelegatedPolicyChange([]byte(base), []byte(n), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
}

// Under host-share-start-check: enforce an owner is checked fail-closed: no
// owner, a pattern owner and an unresolvable policy grant nothing.
func TestHostShareAccessForOwnerEnforced(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, sharePolicy)
	for _, c := range []struct {
		owner, entry string
		want         bool
	}{
		{"alice", "accounts/team-a", true},
		{"alice", "models/llm/big", true},
		{"alice", "accounts/team-b", false},
		{"olga", "anything", true},
		{"admin", "anything", true},
		{"stranger", "accounts", false},
		{"ghost", "accounts", false},
		{"", "accounts", false},
		{"  ", "accounts", false},
		{"*", "accounts", false},
		{" * ", "accounts", false},
		{"group:team-a", "accounts/team-a", false},
		{"group:admins", "anything", false},
	} {
		got := pe.HostShareAccessForOwnerEnforced(c.owner)
		if got.Allows(c.entry) != c.want {
			t.Errorf("owner %q attaching %q = %v, want %v", c.owner, c.entry, !c.want, c.want)
		}
		if !c.want && got.All() {
			t.Errorf("owner %q: All() = true", c.owner)
		}
	}

	var none *PolicyEngine
	aclOnly := mustPolicy(t, `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}]}`)
	for name, e := range map[string]*PolicyEngine{"no policy": none, "no nexus rules": aclOnly} {
		for _, owner := range []string{"alice", "admin", ""} {
			if a := e.HostShareAccessForOwnerEnforced(owner); a.All() || a.Allows("accounts") {
				t.Errorf("%s: owner %q gets restricted shares", name, owner)
			}
		}
		// The warn-mode lookup keeps its exemption.
		if !e.HostShareAccessForOwner("alice").All() {
			t.Errorf("%s: HostShareAccessForOwner changed", name)
		}
	}
	if a := AsAppPolicy(nil).HostShareAccessForOwnerEnforced("alice"); a.All() || a.Allows("accounts") {
		t.Error("nil app policy grants restricted shares")
	}
	if a := domain.AppPolicy(domain.OpenPolicy{}).HostShareAccessForOwnerEnforced("alice"); a.All() || a.Allows("accounts") {
		t.Error("open policy grants restricted shares under enforce")
	}
}

func TestShareScopeSubjectPlaceholderParse(t *testing.T) {
	t.Parallel()
	rule := func(entry string) string {
		return `{"nexus": [{"principals": ["a"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["` + entry + `"]}}]}`
	}
	for _, entry := range []string{"accounts/{subject}", "accounts/{subject}/cache", "home/users/{subject}", "a/{subject}/{subject}"} {
		if _, err := ParsePolicy([]byte(rule(entry))); err != nil {
			t.Errorf("%s: %v", entry, err)
		}
	}
	for _, entry := range []string{
		"{subject}", "{subject}/x", "acc{subject}/x", "accounts/u-{subject}", "accounts/{subject}x",
		"accounts/{Subject}", "accounts/{email}", "accounts/{subject", "accounts/subject}", "accounts/{}",
		"accounts/{subject}/", "accounts//{subject}",
	} {
		if _, err := ParsePolicy([]byte(rule(entry))); err == nil {
			t.Errorf("%s: accepted", entry)
		}
	}
}

func TestShareScopeSubjectPlaceholderMatching(t *testing.T) {
	t.Parallel()
	pe := mustPolicy(t, `{
	"groups": {"users": ["alice", "bob", "oidc:carol", "*"]},
	"nexus": [
		{"principals": ["group:users"], "capabilities": ["host-share:attach"], "share_scope": {"shares": ["accounts/{subject}", "cache"]}}
	]
}`)
	key := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	for _, c := range []struct {
		p     Principal
		entry string
		want  bool
	}{
		{key("alice"), "accounts/alice", true},
		{key("alice"), "accounts/alice/deep", true},
		{key("alice"), "accounts/bob", false},
		{key("alice"), "accounts/alicex", false},
		{key("alice"), "accounts", false},
		{key("alice"), "accounts/{subject}", false}, // the placeholder is never literal
		{key("alice"), "cache/x", true},
		{key("bob"), "accounts/bob", true},
		{key("bob"), "accounts/alice", false},
		// An OIDC person's name, "oidc:carol", is not a subpath segment: the
		// placeholder grants nothing, the rule's other entries still do.
		{Principal{Subject: "carol", AuthMethod: "oidc"}, "accounts/carol", false},
		{Principal{Subject: "carol", AuthMethod: "oidc"}, "accounts/oidc:carol", false},
		{Principal{Subject: "carol", AuthMethod: "oidc"}, "cache", true},
	} {
		if got := pe.HostShareAccess(c.p).Allows(c.entry); got != c.want {
			t.Errorf("%s (%s) attaching %q = %v, want %v", c.p.Subject, c.p.AuthMethod, c.entry, got, c.want)
		}
	}
	if got := pe.HostShareAccess(key("alice")).Shares(); got != "accounts/alice, cache" {
		t.Errorf("Shares() = %q", got)
	}
	if got := pe.HostShareAccess(Principal{Subject: "carol", AuthMethod: "oidc"}).Shares(); got != "cache" {
		t.Errorf("OIDC Shares() = %q", got)
	}
	// Owners are checked by the same name.
	for _, c := range []struct {
		owner, entry string
		want         bool
	}{
		{"alice", "accounts/alice", true},
		{"alice", "accounts/bob", false},
		{"bob", "accounts/bob/x", true},
		{"*", "accounts/*", false},
		{"oidc:carol", "accounts/carol", false},
	} {
		if got := pe.HostShareAccessForOwner(c.owner).Allows(c.entry); got != c.want {
			t.Errorf("owner %q attaching %q = %v, want %v", c.owner, c.entry, got, c.want)
		}
		if got := pe.HostShareAccessForOwnerEnforced(c.owner).Allows(c.entry); got != c.want {
			t.Errorf("enforced owner %q attaching %q = %v, want %v", c.owner, c.entry, got, c.want)
		}
	}
}
