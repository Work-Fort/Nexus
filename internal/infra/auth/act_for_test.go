// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"strings"
	"testing"
)

const actForPolicy = `{
	"groups": {
		"root":   ["kaz"],
		"ops":    ["opsbot"],
		"agents": ["builder"],
	},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate", "key:admin"]},
		{"principals": ["service-flow"], "capabilities": ["vm:launch", "device:use", "device:delegate"]},
		{"principals": ["personal"], "capabilities": ["vm:launch", "device:use"]},
		{"principals": ["nodeadmin"], "capabilities": ["node:admin"]},
		{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},
	],
}`

func TestMayActFor(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(actForPolicy))
	if err != nil {
		t.Fatal(err)
	}
	p := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	for _, tc := range []struct {
		caller, principal string
		want              bool
	}{
		{"builder", "", true},
		{"builder", "builder", true},
		{"builder", " builder ", true},
		{"builder", "other", false},
		{"service-flow", "other", true},
		{"personal", "other", false},
		{"personal", "personal", true},
		{"nodeadmin", "other", true},
		{"kaz", "other", true},
	} {
		if got := MayActFor(pe, p(tc.caller), tc.principal); got != tc.want {
			t.Errorf("MayActFor(%q, %q) = %v, want %v", tc.caller, tc.principal, got, tc.want)
		}
	}
	if !MayActFor(nil, p("builder"), "other") {
		t.Error("no policy refused")
	}
}

// device:use permits acting for other identities, so a delegated admin can
// neither grant it nor change who holds it.
func TestDelegatedAdminCannotGrantDeviceUse(t *testing.T) {
	t.Parallel()
	edit := func(old, new string) string { return strings.Replace(actForPolicy, old, new, 1) }
	refused := map[string]string{
		"grant to agents": edit(`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}`, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch", "device:use"]}`),
		"new rule":        edit(`"nexus": [`, `"nexus": [{"principals": ["opsbot"], "capabilities": ["device:use"]},`),
		"drop the rule":   edit(`{"principals": ["service-flow"], "capabilities": ["vm:launch", "device:use", "device:delegate"]},`, ``),
		"grant delegate":  edit(`{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}`, `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch", "device:delegate"]}`),
	}
	for name, n := range refused {
		if err := CheckDelegatedPolicyChange([]byte(actForPolicy), []byte(n), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
	ok := edit(`"agents": ["builder"]`, `"agents": ["builder", "tester"]`)
	if err := CheckDelegatedPolicyChange([]byte(actForPolicy), []byte(ok), nil, nil); err != nil {
		t.Errorf("ordinary change refused: %v", err)
	}
}
