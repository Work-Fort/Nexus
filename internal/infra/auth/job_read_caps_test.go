// SPDX-License-Identifier: Apache-2.0
package auth

import (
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

// A delegated admin may grant every job capability, scoped ones included.
func TestJobCapabilitiesAreDelegated(t *testing.T) {
	t.Parallel()
	for _, c := range []string{CapJobReadAll, CapJobDelegatedRead, CapJobAssertProject, "job:read:project:prj_x", "job:read:team:t", "job:submit:project:prj_x"} {
		n := strings.Replace(tierPolicy, `["vm:launch"]},`, `["vm:launch"]}, {"principals": ["opsbot"], "capabilities": ["`+c+`"]},`, 1)
		mustAllowDelegated(t, c, tierPolicy, n)
	}
}
