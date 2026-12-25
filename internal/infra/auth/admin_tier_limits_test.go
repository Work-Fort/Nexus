// SPDX-License-Identifier: Apache-2.0
package auth

import "testing"

func TestDelegatedLimitsWidening(t *testing.T) {
	t.Parallel()
	limited := guardEdit(t,
		`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"]},`,
		`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8}},`)
	edit := func(newRule string) string {
		return replaceOnce(t, limited,
			`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8}},`, newRule)
	}
	refused := map[string]string{
		"raise max_vms":  edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 3, "max_memory_gib": 8}},`),
		"unlimit memory": edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2}},`),
		"enable gpu":     edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8, "gpu": true}},`),
		"extra unlimited rule": edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8}},
		{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:logs"]},`),
	}
	allowed := map[string]string{
		"narrow max_vms": edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 1, "max_memory_gib": 8}},`),
		"onboard new principal with limits": edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8}},
		{"principals": ["newagent"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 4}},`),
	}
	for name, n := range refused {
		if _, err := ParsePolicy([]byte(n)); err != nil {
			t.Fatalf("%s: invalid policy: %v", name, err)
		}
		if err := CheckDelegatedPolicyChange([]byte(limited), []byte(n), nil, []string{"opsbot"}); err == nil {
			t.Errorf("%s: allowed, want refused", name)
		}
	}
	for name, n := range allowed {
		if err := CheckDelegatedPolicyChange([]byte(limited), []byte(n), nil, []string{"opsbot"}); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func replaceOnce(t *testing.T, s, old, new string) string {
	t.Helper()
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	t.Fatalf("edit target %q not found", old)
	return ""
}
