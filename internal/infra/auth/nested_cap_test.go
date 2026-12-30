// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"slices"
	"testing"
)

// Only the super-admin tier may grant vm:nested-containers or widen who has it.
func TestVMNestedContainersIsProtectedCapability(t *testing.T) {
	if !IsProtectedCapability("vm:nested-containers") || !slices.Contains(KnownCapabilities(), "vm:nested-containers") {
		t.Fatal("vm:nested-containers is not a known, protected capability")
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
		if _, err := ParsePolicy(changed); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := CheckDelegatedPolicyChange(base, changed, nil, []string{"opsbot"}); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s by a delegated admin: %v", name, err)
		}
	}
	a := &AdminAuthority{Policy: func() *PolicyEngine { return pe }}
	for who, want := range map[string]AdminTier{"kaz": TierSuper, "opsbot": TierDelegated} {
		if got := a.Tier(Principal{Subject: who, AuthMethod: "apikey"}, true); got != want {
			t.Errorf("tier of %s = %v, want %v", who, got, want)
		}
	}
	if !a.IsProtectedIdentity("n1") || a.IsProtectedIdentity("builder") {
		t.Error("holders of vm:nested-containers are not the protected identities")
	}
}
