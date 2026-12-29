// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The job read scopes and project binding are granted only by name: "*" and node:admin don't
// imply them.
func TestJobScopedCapabilitiesAreExplicitOnly(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["root"], "capabilities": ["*"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["flow"], "capabilities": ["job:delegated_read", "job:assert_project"]},
		{"principals": ["dev"], "capabilities": ["job:submit:project:prj_a", "job:read:project:prj_b", "job:read:team:t1"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	for _, c := range []string{CapJobDelegatedRead, CapJobAssertProject} {
		for _, who := range []string{"root", "admin", "dev"} {
			if pe.GrantsExplicitCapability(p(who), c) {
				t.Errorf("%s holds %s", who, c)
			}
		}
		if !pe.GrantsExplicitCapability(p("flow"), c) {
			t.Errorf("flow lacks %s", c)
		}
	}
	if got := pe.ExplicitCapabilitiesWithPrefix(p("root"), CapJobReadProjectPrefix); len(got) != 0 {
		t.Errorf("* grants project reads: %v", got)
	}
	if got := pe.ExplicitCapabilitiesWithPrefix(p("dev"), CapJobSubmitProjectPrefix); !slices.Equal(got, []string{"job:submit:project:prj_a"}) {
		t.Errorf("dev's submit projects: %v", got)
	}
	if got := pe.ExplicitCapabilitiesWithPrefix(p("dev"), CapJobReadTeamPrefix); !slices.Equal(got, []string{"job:read:team:t1"}) {
		t.Errorf("dev's team reads: %v", got)
	}
	if pe.GrantsExplicitCapability(Principal{AuthMethod: AuthMethodDevicePeer, DevicePeerID: "n"}, CapJobDelegatedRead) {
		t.Error("a device peer holds job:delegated_read")
	}
}

// Only the super-admin tier may grant or widen job:read_all, the delegated read, project
// assertion and the scoped job capabilities.
func TestJobCapabilitiesAreSuperAdminTier(t *testing.T) {
	t.Parallel()
	for _, c := range []string{CapJobReadAll, CapJobDelegatedRead, CapJobAssertProject, "job:read:project:prj_x", "job:read:team:t", "job:submit:project:prj_x"} {
		n := strings.Replace(tierPolicy, `["vm:launch"]},`, `["vm:launch"]}, {"principals": ["opsbot"], "capabilities": ["`+c+`"]},`, 1)
		if n == tierPolicy {
			t.Fatal("policy not changed")
		}
		if err := CheckDelegatedPolicyChange([]byte(tierPolicy), []byte(n), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("delegated admin granted %s: %v", c, err)
		}
	}
}
