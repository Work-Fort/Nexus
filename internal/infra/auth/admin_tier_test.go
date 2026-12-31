// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tierPolicy = `{
	"groups": {
		"root":   ["kaz"],
		"ops":    ["opsbot"],
		"agents": ["builder"],
	},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate", "key:admin"]},
		{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},
	],
}`

func TestAdminAuthorityTier(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(tierPolicy))
	if err != nil {
		t.Fatal(err)
	}
	a := &AdminAuthority{Policy: func() *PolicyEngine { return pe }, BootstrapAdmins: []string{"breakglass"}}
	cases := []struct {
		p    Principal
		auth bool
		want AdminTier
	}{
		{Principal{Subject: "kaz", AuthMethod: "oidc"}, true, TierSuper},
		{Principal{Subject: "opsbot", AuthMethod: "apikey"}, true, TierDelegated},
		{Principal{Subject: "builder", AuthMethod: "apikey"}, true, TierNone},
		{Principal{Subject: "breakglass", AuthMethod: "mtls"}, true, TierSuper},
		{Principal{Subject: "loopback", AuthMethod: "loopback"}, true, TierSuper},
		{Principal{}, false, TierNone},
	}
	for _, c := range cases {
		if got := a.Tier(c.p, c.auth); got != c.want {
			t.Errorf("Tier(%+v) = %s, want %s", c.p, got, c.want)
		}
	}
	// no policy at all: open standalone mode stays as before
	open := &AdminAuthority{}
	if got := open.Tier(Principal{}, false); got != TierSuper {
		t.Errorf("open Tier = %s, want super", got)
	}
	if !a.IsProtectedIdentity("kaz") || !a.IsProtectedIdentity("breakglass") || a.IsProtectedIdentity("builder") || !a.IsProtectedIdentity("opsbot") {
		t.Error("IsProtectedIdentity misclassified")
	}
	if ParseAdminTier(TierDelegated.String()) != TierDelegated || ParseAdminTier("bogus") != TierNone {
		t.Error("ParseAdminTier round trip")
	}
}

func TestCheckDelegatedPolicyChange(t *testing.T) {
	t.Parallel()
	edit := func(old, new string) string { return strings.Replace(tierPolicy, old, new, 1) }
	ok := []string{
		edit(`"agents": ["builder"]`, `"agents": ["builder", "tester"]`),
		edit(`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},`, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch", "build:submit"]},`),
		edit(`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},`, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}, {"principals": ["newbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:exec"]},`),
	}
	for i, n := range ok {
		if err := CheckDelegatedPolicyChange([]byte(tierPolicy), []byte(n), nil, nil); err != nil {
			t.Errorf("allowed change %d refused: %v", i, err)
		}
	}
	refused := map[string]string{
		"join root":           edit(`"root":   ["kaz"]`, `"root":   ["kaz", "opsbot"]`),
		"drop root member":    edit(`"root":   ["kaz"]`, `"root":   []`),
		"grant star":          edit(`["policy:delegate", "key:admin"]`, `["*"]`),
		"grant policy:admin":  edit(`["vm:launch"]}`, `["vm:launch", "policy:admin"]}`),
		"grant image:import":  edit(`["vm:launch"]}`, `["vm:launch", "image:import"]}`),
		"edit super rule":     edit(`{"principals": ["group:root"], "capabilities": ["*"]},`, `{"principals": ["group:root", "opsbot"], "capabilities": ["*"]},`),
		"add acl":             edit(`"nexus": [`, `"acls": [{"action": "allow", "src": ["opsbot"], "methods": ["*"], "paths": ["*"]}], "nexus": [`),
		"rule naming root":    edit(`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},`, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}, {"principals": ["kaz"], "capabilities": ["vm:exec"]},`),
		"move kaz to agents":  edit(`"agents": ["builder"]`, `"agents": ["builder", "kaz"]`),
		"group named as root": edit(`"agents": ["builder"],`, `"agents": ["builder"], "kaz": ["opsbot"],`),
		// padded / spaced spellings the policy engine resolves to "root"
		"padded root key":         edit(`"agents": ["builder"],`, `"agents": ["builder"], "root ": ["opsbot"],`),
		"leading-space group key": edit(`"agents": ["builder"],`, `"agents": ["builder"], " group:root": ["opsbot"],`),
		"spaced group: key":       edit(`"agents": ["builder"],`, `"agents": ["builder"], "group: root": ["opsbot"],`),
		// delegated admins may not widen their own tier (policy:delegate, key:admin)
		"widen own tier":   edit(`"ops":    ["opsbot"]`, `"ops":    ["opsbot", "opsbot2"]`),
		"grant delegate":   edit(`["vm:launch"]}`, `["vm:launch", "policy:delegate"]}`),
		"grant key:admin":  edit(`["vm:launch"]}`, `["vm:launch", "key:admin"]}`),
		"grant admin:keys": edit(`["vm:launch"]}`, `["vm:launch", "admin:keys"]}`),
		// device:attach is protected: only the super-admin tier grants it
		"grant device:attach": edit(`["vm:launch"]}`, `["vm:launch", "device:attach"]}`),
		"nest into root":      strings.Replace(edit(`"root":   ["kaz"]`, `"root":   ["kaz", "group:agents"]`), "", "", 1),
	}
	for name, n := range refused {
		old := tierPolicy
		if name == "nest into root" {
			// root already nests agents: agents becomes protected, so joining it is refused
			old = n
			n = strings.Replace(n, `"agents": ["builder"]`, `"agents": ["builder", "opsbot"]`, 1)
		}
		if err := CheckDelegatedPolicyChange([]byte(old), []byte(n), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
	// bootstrap admins are protected too
	withBG := edit(`"agents": ["builder"]`, `"agents": ["builder", "breakglass"]`)
	if err := CheckDelegatedPolicyChange([]byte(tierPolicy), []byte(withBG), []string{"breakglass"}, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
		t.Errorf("bootstrap membership change err = %v", err)
	}
	if err := CheckDelegatedPolicyChange(nil, []byte(tierPolicy), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
		t.Errorf("seed err = %v", err)
	}
}

// TestPaddedGroupKeysWouldEscalate proves the padded spellings refused above really grant
// super-admin through the policy engine, so the check is not merely cosmetic.
func TestPaddedGroupKeysWouldEscalate(t *testing.T) {
	t.Parallel()
	// "group: root" escalates when a super rule names the bare "root"; tierPolicy names
	// "group:root", so check that spelling against a bare-named variant.
	bare := strings.Replace(tierPolicy, `{"principals": ["group:root"]`, `{"principals": ["root"]`, 1)
	for key, base := range map[string]string{`"root "`: tierPolicy, `" group:root"`: tierPolicy, `"group: root"`: bare} {
		n := strings.Replace(base, `"agents": ["builder"],`, `"agents": ["builder"], `+key+`: ["opsbot"],`, 1)
		eng, err := ParsePolicy([]byte(n))
		if err != nil {
			t.Fatalf("%s: parse: %v", key, err)
		}
		a := &AdminAuthority{Policy: func() *PolicyEngine { return eng }}
		if got := a.Tier(Principal{Subject: "opsbot", AuthMethod: "mtls"}, true); got != TierSuper {
			t.Fatalf("%s: tier = %v, want super (engine normalizes the key)", key, got)
		}
	}
}

func TestPrincipalIsClusterPeer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		p    Principal
		want bool
	}{
		{"peer token", Principal{Subject: "node-b", AuthMethod: "peer_token"}, true},
		{"mtls node peer", Principal{Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls", Groups: []string{groupClusterPeers}}, true},
		{"mtls agent cert", Principal{Subject: "agent-x", AuthMethod: "mtls"}, false},
		{"mtls agent claiming group", Principal{Subject: "agent-x", AuthMethod: "mtls", Groups: []string{groupClusterPeers}}, false},
		{"mtls peer id without group", Principal{Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls"}, false},
		{"oidc with peer group", Principal{Subject: "u", PeerID: "u", AuthMethod: "oidc", Groups: []string{groupClusterPeers}}, false},
	}
	for _, c := range cases {
		if got := c.p.IsClusterPeer(); got != c.want {
			t.Errorf("%s: IsClusterPeer = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestStorePolicyHolderHotSwapAndLegacyFallback(t *testing.T) {
	t.Parallel()
	legacy, err := ParsePolicy([]byte(`{"nexus": [{"principals": ["legacy"], "capabilities": ["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	h := &StorePolicyHolder{Legacy: func() *PolicyEngine { return legacy }}
	if h.Engine() != legacy {
		t.Fatal("holder without a database revision must fall back to legacy")
	}
	if _, _, ok := h.Active(); ok {
		t.Fatal("no active revision expected")
	}
	if err := h.SetRevision(1, []byte(tierPolicy)); err != nil {
		t.Fatal(err)
	}
	if h.Engine() == legacy {
		t.Fatal("database revision must take precedence over legacy")
	}
	before := h.Engine()
	if err := h.SetRevision(2, []byte(`{not valid`)); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if h.Engine() != before {
		t.Fatal("invalid policy must leave the active engine untouched")
	}
	if rev, sha, ok := h.Active(); !ok || rev != 1 || sha != PolicySHA256([]byte(tierPolicy)) {
		t.Fatalf("Active = %d %s %v", rev, sha, ok)
	}

	// middleware reads the live provider on every request: a swap applies immediately
	mw := Middleware(MiddlewareConfig{PolicyProvider: h.Engine, RequireAuth: true, AllowLoopback: false,
		APIKeys: staticKeys{"nxk_builder": "builder", "nxk_bg": "breakglass"}, BootstrapAdmins: []string{"breakglass"}},
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	do := func(key, method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := do("nxk_builder", http.MethodPost, "/v1/drives"); c != http.StatusForbidden {
		t.Fatalf("builder drive create = %d, want 403", c)
	}
	if err := h.SetRevision(2, []byte(`{"nexus": [{"principals": ["builder"], "capabilities": ["drive:create"]}]}`)); err != nil {
		t.Fatal(err)
	}
	if c := do("nxk_builder", http.MethodPost, "/v1/drives"); c != http.StatusNoContent {
		t.Fatalf("builder drive create after swap = %d, want 204", c)
	}
	// a bootstrap admin is never locked out, even by a policy that does not name it
	if c := do("nxk_bg", http.MethodPut, "/v1/admin/policy"); c != http.StatusNoContent {
		t.Fatalf("bootstrap admin = %d, want 204", c)
	}
	if c := do("nxk_builder", http.MethodPut, "/v1/admin/policy"); c != http.StatusForbidden {
		t.Fatalf("non-admin policy put = %d, want 403", c)
	}
}

type staticKeys map[string]string

func (k staticKeys) ValidateAPIKey(_ context.Context, raw string) (Principal, error) {
	if s, ok := k[raw]; ok {
		return Principal{Subject: s, AuthMethod: "apikey"}, nil
	}
	return Principal{}, ErrInvalidAPIKey
}

func TestAdminAuthorityEmptyPolicyWithBootstrapAdmins(t *testing.T) {
	t.Parallel()
	a := &AdminAuthority{Policy: func() *PolicyEngine { return nil }, BootstrapAdmins: []string{"root"}}
	if got := a.Tier(Principal{Subject: "root", AuthMethod: "mtls"}, true); got != TierSuper {
		t.Errorf("bootstrap admin on empty policy = %s, want super", got)
	}
	if got := a.Tier(Principal{Subject: "someone", AuthMethod: "apikey"}, true); got != TierNone {
		t.Errorf("other caller on empty policy with bootstrap admins = %s, want none", got)
	}
	if got := a.Tier(Principal{Subject: "loopback", AuthMethod: "loopback"}, true); got != TierSuper {
		t.Errorf("loopback on empty policy = %s, want super", got)
	}
}

func TestDelegatedStrongCapabilityChangesAreSuperTier(t *testing.T) {
	t.Parallel()
	for _, c := range []string{CapNodeAdmin, CapVMPrivileged, CapVMNestedContainers, CapImageImport, CapBuildProfile, CapNodeOperate, CapHostShareAttach, CapDriveSnapshotAdmin} {
		t.Run(c, func(t *testing.T) {
			t.Parallel()
			base := strings.Replace(tierPolicy, `"agents": ["builder"],`, `"agents": ["builder"], "strong": ["s1", "group:inner"], "inner": ["s2"],`, 1)
			base = strings.Replace(base, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},`,
				`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}, {"principals": ["group:strong"], "capabilities": ["`+c+`"]},`, 1)
			if _, err := ParsePolicy([]byte(base)); err != nil {
				t.Fatal(err)
			}
			edit := func(old, new string) string {
				t.Helper()
				if !strings.Contains(base, old) {
					t.Fatalf("edit target %q not in policy", old)
				}
				return strings.Replace(base, old, new, 1)
			}
			if err := CheckDelegatedPolicyChange([]byte(base), []byte(edit(`"agents": ["builder"]`, `"agents": ["builder", "tester"]`)), nil, nil); err != nil {
				t.Errorf("ordinary group change refused: %v", err)
			}
			for name, n := range map[string]string{
				"grant to an ordinary rule": edit(`"capabilities": ["vm:launch"]},`, `"capabilities": ["vm:launch", "`+c+`"]},`),
				"add a new rule":            edit(`"nexus": [`, `"nexus": [{"principals": ["builder"], "capabilities": ["`+c+`"]},`),
				"widen its principals":      edit(`["group:strong"]`, `["group:strong", "builder"]`),
				"remove the rule":           edit(`, {"principals": ["group:strong"], "capabilities": ["`+c+`"]}`, ``),
				"join the group":            edit(`"strong": ["s1", "group:inner"]`, `"strong": ["s1", "group:inner", "builder"]`),
				"join a nested group":       edit(`"inner": ["s2"]`, `"inner": ["s2", "builder"]`),
			} {
				if err := CheckDelegatedPolicyChange([]byte(base), []byte(n), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
					t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
				}
			}
		})
	}
}

// TestIsProtectedIdentityStrongCapabilities proves a holder of any protected capability is
// super-admin tier for key management, while an ordinary agent is not.
func TestIsProtectedIdentityStrongCapabilities(t *testing.T) {
	t.Parallel()
	for _, c := range protectedCapabilities {
		raw := strings.Replace(tierPolicy, `["vm:launch"]}`, `["vm:launch"]}, {"principals": ["holder"], "capabilities": ["`+c+`"]}`, 1)
		pe, err := ParsePolicy([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		a := &AdminAuthority{Policy: func() *PolicyEngine { return pe }}
		if !a.IsProtectedIdentity("holder") {
			t.Errorf("holder of %s not protected", c)
		}
		if a.IsProtectedIdentity("builder") {
			t.Errorf("%s: ordinary agent protected", c)
		}
	}
}
