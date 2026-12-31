// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"slices"
	"testing"
)

// A delegated admin may grant vm:nested-containers and widen who has it; its holders are not
// super-admins.
func TestVMNestedContainersIsDelegatedCapability(t *testing.T) {
	if IsProtectedCapability("vm:nested-containers") || !slices.Contains(KnownCapabilities(), "vm:nested-containers") {
		t.Fatal("vm:nested-containers is not a known, unprotected capability")
	}
	policy := func(builderCaps, scope, nesters string) []byte {
		return []byte(`{
			"groups": {"nesters": [` + nesters + `]},
			"nexus": [
				{"principals": ["kaz"], "capabilities": ["policy:admin"]},
				{"principals": ["opsbot"], "capabilities": ["policy:delegate"]},
				{"principals": ["builder"], "capabilities": [` + builderCaps + `], "vm_scope": {"owner": "self"}},
				{"principals": ["group:nesters"], "capabilities": ["vm:nested-containers"]` + scope + `}
			]}`)
	}
	const scoped = `, "vm_scope": {"tags": ["boxes"]}`
	base := policy(`"vm:launch"`, scoped, `"n1"`)
	pe, err := ParsePolicy(base)
	if err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]byte{
		"grant":          policy(`"vm:launch", "vm:nested-containers"`, scoped, `"n1"`),
		"widen scope":    policy(`"vm:launch"`, ``, `"n1"`),
		"join the group": policy(`"vm:launch"`, scoped, `"n1", "builder"`),
	} {
		mustAllowDelegated(t, name, string(base), string(changed))
	}
	a := &AdminAuthority{Policy: func() *PolicyEngine { return pe }}
	for who, want := range map[string]AdminTier{"kaz": TierSuper, "opsbot": TierDelegated} {
		if got := a.Tier(Principal{Subject: who, AuthMethod: "apikey"}, true); got != want {
			t.Errorf("tier of %s = %v, want %v", who, got, want)
		}
	}
	if a.IsProtectedIdentity("n1") || a.IsProtectedIdentity("builder") || !a.IsProtectedIdentity("kaz") {
		t.Error("only the super-admin is a protected identity")
	}
}
