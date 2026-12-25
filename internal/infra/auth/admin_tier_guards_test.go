// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// guardPolicy has a super-admin (kaz), two delegated admins (opsbot through a group, keybot
// by name, reachable by email too), a team group holding opsbot, and ordinary agents with
// narrow vm_scopes.
const guardPolicy = `{
	"groups": {
		"root":   ["kaz"],
		"ops":    ["opsbot"],
		"team":   ["opsbot", "helper"],
		"outer":  ["group:team"],
		"agents": ["builder"],
		"crew":   ["worker"],
	},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate"]},
		{"principals": ["keybot", "keybot@example.com"], "capabilities": ["key:admin"]},
		{"principals": ["group:outer"], "vm_scope": {"tags": ["team"]}, "capabilities": ["vm:exec"]},
		{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},
		{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"]},
		{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}, "capabilities": ["vm:exec"]},
		{"principals": ["rootbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"allow_root": true}},
	],
	"tests": [
		{"principal": "builder", "allow": ["vm:launch"]},
	],
}`

func guardEdit(t *testing.T, old, new string) string {
	t.Helper()
	if !strings.Contains(guardPolicy, old) {
		t.Fatalf("edit target %q not in policy", old)
	}
	return strings.Replace(guardPolicy, old, new, 1)
}

func TestGuardPolicyParses(t *testing.T) {
	t.Parallel()
	if _, err := ParsePolicy([]byte(guardPolicy)); err != nil {
		t.Fatal(err)
	}
}

func checkGuards(t *testing.T, allowed, refused map[string]string, caller []string) {
	t.Helper()
	for name, n := range allowed {
		if _, err := ParsePolicy([]byte(n)); err != nil {
			t.Fatalf("%s: invalid policy: %v", name, err)
		}
		if err := CheckDelegatedPolicyChange([]byte(guardPolicy), []byte(n), nil, caller); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, n := range refused {
		if err := CheckDelegatedPolicyChange([]byte(guardPolicy), []byte(n), nil, caller); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
}

func TestDelegatedRule2AnyAdmin(t *testing.T) {
	t.Parallel()
	e := func(o, n string) string { return guardEdit(t, o, n) }
	allowed := map[string]string{
		"onboard an agent":     e(`"agents": ["builder"]`, `"agents": ["builder", "tester"]`),
		"new agent own VMs":    e(`"nexus": [`, `"nexus": [{"principals": ["newbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:exec"]},`),
		"crew member":          e(`"crew":   ["worker"]`, `"crew":   ["worker", "worker2"]`),
		"ordinary build grant": e(`"capabilities": ["vm:launch"]},`, `"capabilities": ["vm:launch", "build:submit"]},`),
	}
	refused := map[string]string{
		// rules applying to a delegated admin, directly, by email, by group or nested group
		"edit own team rule":           e(`{"principals": ["group:outer"], "vm_scope": {"tags": ["team"]}, "capabilities": ["vm:exec"]},`, `{"principals": ["group:outer"], "vm_scope": {"tags": ["team"]}, "capabilities": ["vm:exec", "build:submit"]},`),
		"rule naming other admin":      e(`"nexus": [`, `"nexus": [{"principals": ["keybot"], "capabilities": ["build:submit"]},`),
		"rule naming admin email":      e(`"nexus": [`, `"nexus": [{"principals": ["keybot@example.com"], "capabilities": ["build:submit"]},`),
		"rule naming admin group":      e(`"nexus": [`, `"nexus": [{"principals": ["group:ops"], "capabilities": ["build:submit"]},`),
		"rule naming super":            e(`"nexus": [`, `"nexus": [{"principals": ["kaz"], "capabilities": ["build:submit"]},`),
		"wildcard rule":                e(`"nexus": [`, `"nexus": [{"principals": ["*"], "capabilities": ["build:submit"]},`),
		"remove admin's rule":          e(`{"principals": ["group:outer"], "vm_scope": {"tags": ["team"]}, "capabilities": ["vm:exec"]},`, ``),
		"rule names admin after":       e(`{"principals": ["group:agents"]`, `{"principals": ["group:agents", "opsbot"]`),
		"rule names admin group after": e(`{"principals": ["group:agents"]`, `{"principals": ["group:agents", " group: ops"]`),
		// groups an admin belongs to, before or after
		"team gains member":      e(`"team":   ["opsbot", "helper"]`, `"team":   ["opsbot", "helper", "x"]`),
		"outer gains member":     e(`"outer":  ["group:team"]`, `"outer":  ["group:team", "x"]`),
		"admin joins agents":     e(`"agents": ["builder"]`, `"agents": ["builder", "opsbot"]`),
		"other admin joins crew": e(`"crew":   ["worker"]`, `"crew":   ["worker", "keybot"]`),
		"super joins crew":       e(`"crew":   ["worker"]`, `"crew":   ["worker", "kaz"]`),
		"admin group nests":      e(`"crew":   ["worker"]`, `"crew":   ["worker", "group:ops"]`),
		"admin leaves team":      e(`"team":   ["opsbot", "helper"]`, `"team":   ["helper"]`),
	}
	checkGuards(t, allowed, refused, nil)
}

func TestDelegatedRule2Caller(t *testing.T) {
	t.Parallel()
	// The caller is in "squad" only through its token, which the policy cannot see.
	base := guardEdit(t, `"nexus": [`, `"nexus": [{"principals": ["group:squad"], "vm_scope": {"tags": ["sq"]}, "capabilities": ["vm:exec"]},`)
	n := strings.Replace(base, `"vm_scope": {"tags": ["sq"]}`, `"vm_scope": {"tags": ["sq"]}, "limits": {"max_vms": 9}`, 1)
	caller := AdminCallerNames(Principal{Subject: "opsbot", AuthMethod: "apikey", Groups: []string{"squad"}})
	if !slices.Contains(caller, "group:squad") {
		t.Fatalf("caller names %v lack the token group", caller)
	}
	if err := CheckDelegatedPolicyChange([]byte(base), []byte(n), nil, nil); err != nil {
		t.Fatalf("without caller names: %v", err)
	}
	if err := CheckDelegatedPolicyChange([]byte(base), []byte(n), nil, caller); !errors.Is(err, ErrDelegatedPolicyChange) {
		t.Errorf("rule applying to the caller through its token group: err = %v", err)
	}
	oidc := AdminCallerNames(Principal{Subject: "abc", AuthMethod: "oidc", Email: "a@example.com"})
	if !slices.Contains(oidc, "oidc:abc") || !slices.Contains(oidc, "a@example.com") {
		t.Errorf("oidc caller names = %v", oidc)
	}
}

func TestDelegatedAllowRoot(t *testing.T) {
	t.Parallel()
	e := func(o, n string) string { return guardEdit(t, o, n) }
	allowed := map[string]string{
		"turn off":    e(`"limits": {"allow_root": true}`, `"limits": {"allow_root": false}`),
		"remove rule": e(`{"principals": ["rootbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"allow_root": true}},`, ``),
	}
	refused := map[string]string{
		"turn on":         e(`{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}, "capabilities": ["vm:exec"]},`, `{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}, "capabilities": ["vm:exec"], "limits": {"allow_root": true}},`),
		"new root rule":   e(`"nexus": [`, `"nexus": [{"principals": ["newbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"allow_root": true}},`),
		"widen root rule": e(`{"principals": ["rootbot"]`, `{"principals": ["rootbot", "builder"]`),
	}
	checkGuards(t, allowed, refused, nil)

	// A group named by an allow_root rule may lose members but not gain any.
	withGroup := strings.Replace(guardPolicy, `{"principals": ["rootbot"]`, `{"principals": ["group:rooters"]`, 1)
	withGroup = strings.Replace(withGroup, `"crew":   ["worker"],`, `"crew":   ["worker"], "rooters": ["r1", "r2"],`, 1)
	if err := CheckDelegatedPolicyChange([]byte(withGroup), []byte(strings.Replace(withGroup, `["r1", "r2"]`, `["r1"]`, 1)), nil, nil); err != nil {
		t.Errorf("shrinking an allow_root group refused: %v", err)
	}
	if err := CheckDelegatedPolicyChange([]byte(withGroup), []byte(strings.Replace(withGroup, `["r1", "r2"]`, `["r1", "r2", "r3"]`, 1)), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
		t.Errorf("growing an allow_root group: err = %v", err)
	}
}

func TestDelegatedUnscopedVMCapabilities(t *testing.T) {
	t.Parallel()
	e := func(o, n string) string { return guardEdit(t, o, n) }
	allowed := map[string]string{
		"narrow exec, new agent": e(`"nexus": [`, `"nexus": [{"principals": ["newbot"], "vm_scope": {"tags": ["newbot"]}, "capabilities": ["vm:exec"]},`),
		"narrow launch":          e(`"nexus": [`, `"nexus": [{"principals": ["newbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch", "vm:delete"]},`),
		"narrow a scope":         e(`{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}, "capabilities": ["vm:exec"]},`, ``),
		"new member, narrow":     e(`"crew":   ["worker"]`, `"crew":   ["worker", "worker2"]`),
	}
	refused := map[string]string{}
	for _, c := range vmCapabilities {
		refused["unscoped "+c] = e(`"nexus": [`, `"nexus": [{"principals": ["newbot"], "capabilities": ["`+c+`"]},`)
	}
	refused["drop a scope"] = e(`{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}, `, `{"principals": ["runner"], `)
	refused["widen tags"] = e(`{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}`, `{"principals": ["runner"], "vm_scope": {"tags": ["ci", "prod"]}`)
	refused["widen to self"] = e(`{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}`, `{"principals": ["runner"], "vm_scope": {"tags": ["ci"], "owner": "self"}`)
	refused["widen by new rule"] = e(`"nexus": [`, `"nexus": [{"principals": ["runner"], "vm_scope": {"tags": ["prod"]}, "capabilities": ["vm:exec"]},`)
	refused["widen by group"] = e(`"crew":   ["worker"]`, `"crew":   ["worker", "runner"]`)
	refused["widen a group"] = e(`"nexus": [`, `"nexus": [{"principals": ["group:crew"], "vm_scope": {"tags": ["prod"]}, "capabilities": ["vm:exec"]},`)
	checkGuards(t, allowed, refused, nil)

	// A group named by an unscoped grant may not change.
	base := strings.Replace(guardPolicy, `{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, `, `{"principals": ["group:crew"], `, 1)
	if err := CheckDelegatedPolicyChange([]byte(base), []byte(strings.Replace(base, `["worker"]`, `["worker", "w2"]`, 1)), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
		t.Errorf("joining an unscoped vm:exec group: err = %v", err)
	}
}

func TestDelegatedPolicyTests(t *testing.T) {
	t.Parallel()
	e := func(o, n string) string { return guardEdit(t, o, n) }
	allowed := map[string]string{
		"add a test":  e(`"tests": [`, `"tests": [{"principal": "worker", "deny": ["node:admin"]},`),
		"reformatted": e(`{"principal": "builder", "allow": ["vm:launch"]}`, `{"allow": ["vm:launch"],  "principal": "builder"}`),
	}
	refused := map[string]string{
		"change a test": e(`"allow": ["vm:launch"]`, `"allow": ["vm:exec"]`),
		"remove a test": e(`{"principal": "builder", "allow": ["vm:launch"]},`, ``),
		"drop tests":    e(`"tests": [`, `"tests_off": [`),
		"not an array":  e(`"tests": [`, `"tests": {"x": [`),
	}
	refused["not an array"] = strings.Replace(refused["not an array"], `],
}`, `]},
}`, 1)
	for name, n := range allowed {
		if err := CheckDelegatedPolicyChange([]byte(guardPolicy), []byte(n), nil, nil); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, n := range refused {
		if err := CheckDelegatedPolicyChange([]byte(guardPolicy), []byte(n), nil, nil); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	if err := CheckDelegatedPolicyChange([]byte(guardPolicy), []byte(refused["remove a test"]), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
		t.Errorf("remove a test: err = %v, want ErrDelegatedPolicyChange", err)
	}
}
