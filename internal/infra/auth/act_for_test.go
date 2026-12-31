// SPDX-License-Identifier: Apache-2.0
package auth

import (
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

// device:use and device:delegate are ordinary grants for a delegated admin.
func TestDelegatedAdminGrantsDeviceUse(t *testing.T) {
	t.Parallel()
	edit := func(old, new string) string { return strings.Replace(actForPolicy, old, new, 1) }
	const agents = `{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"`
	for name, n := range map[string]string{
		"grant to agents": edit(agents, agents+`, "device:use"`),
		"new rule":        edit(`"nexus": [`, `"nexus": [{"principals": ["opsbot"], "capabilities": ["device:use"]},`),
		"drop the rule":   edit(`{"principals": ["service-flow"], "capabilities": ["vm:launch", "device:use", "device:delegate"]},`, ``),
		"grant delegate":  edit(agents, agents+`, "device:delegate"`),
	} {
		mustAllowDelegated(t, name, actForPolicy, n)
	}
}
