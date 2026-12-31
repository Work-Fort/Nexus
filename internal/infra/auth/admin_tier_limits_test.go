// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestDelegatedLimitsWidening(t *testing.T) {
	t.Parallel()
	limited := guardEdit(t,
		`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"]},`,
		`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8}},`)
	// Another rule opts the policy into hardware limits, so crew has no hardware.
	const runner = `{"principals": ["runner"], "vm_scope": {"tags": ["ci"]}, "capabilities": ["vm:exec"]`
	limited = replaceOnce(t, limited, runner, runner+`, "limits": {"job_device_classes": ["npu"]}`)
	edit := func(newRule string) string {
		return replaceOnce(t, limited,
			`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8}},`, newRule)
	}
	refused := map[string]string{
		"raise max_vms":  edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 3, "max_memory_gib": 8}},`),
		"unlimit memory": edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2}},`),
		"enable gpu":     edit(`{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_memory_gib": 8, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}},`),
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

// limitsPolicy puts worker in group:crew with tight limits, a persistent rule for keeper
// beside a regular one, and a stopped_ttl_sec for ttlbot.
const limitsPolicy = `{
	"groups": {
		"root": ["kaz"],
		"ops":  ["opsbot"],
		"crew": ["worker"],
		"wide": ["other"],
	},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate"]},
		{"principals": ["group:crew"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 2, "max_cores": 2, "max_memory_gib": 4, "max_storage_gib": 4, "max_idle_minutes": 10, "max_duration_minutes": 10}},
		{"principals": ["group:wide"], "vm_scope": {"tags": ["build"]}, "capabilities": ["vm:exec"], "limits": {"max_vms": 9, "max_cores": 9, "max_memory_gib": 9, "max_storage_gib": 9, "max_idle_minutes": 90, "max_duration_minutes": 90, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}},
		{"principals": ["keeper"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 2, "max_cores": 2, "max_memory_gib": 4, "max_storage_gib": 4, "max_idle_minutes": 10, "max_duration_minutes": 10}},
		{"principals": ["keeper"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 2, "max_cores": 2, "max_memory_gib": 4, "max_storage_gib": 4, "max_idle_minutes": 10, "max_duration_minutes": 10, "allow_do_not_reap": true, "max_persistent_vms": 1, "max_persistent_cores": 1, "max_persistent_memory_gib": 1}},
		{"principals": ["ttlbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 1, "max_cores": 1, "max_memory_gib": 1, "max_storage_gib": 1, "max_idle_minutes": 1, "max_duration_minutes": 1, "stopped_ttl_sec": 3600}},
		{"principals": ["defbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 1, "max_cores": 1, "max_memory_gib": 1, "max_storage_gib": 1, "max_idle_minutes": 1, "max_duration_minutes": 1}},
	],
}`

func limitsEdit(t *testing.T, old, new string) string {
	t.Helper()
	return replaceOnce(t, limitsPolicy, old, new)
}

func TestDelegatedLimitsIndirectAndMergeSemantics(t *testing.T) {
	t.Parallel()
	const anchor = `{"principals": ["defbot"]`
	addRule := func(rule string) string { return limitsEdit(t, anchor, rule+",\n\t\t"+anchor) }
	const keeperPersist = `"allow_do_not_reap": true, "max_persistent_vms": 1, "max_persistent_cores": 1, "max_persistent_memory_gib": 1}`
	const ttl = `"max_duration_minutes": 1, "stopped_ttl_sec": 3600}`
	const defbot = `{"principals": ["defbot"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 1, "max_cores": 1, "max_memory_gib": 1, "max_storage_gib": 1, "max_idle_minutes": 1, "max_duration_minutes": 1}}`

	refused := map[string]string{
		"direct rule for group member, omitted limits": addRule(`{"principals": ["worker"], "capabilities": ["vm:read"]}`),
		"direct rule for group member, gpu":            addRule(`{"principals": ["worker"], "capabilities": ["vm:read"], "limits": {"max_vms": 1, "max_cores": 1, "max_memory_gib": 1, "max_storage_gib": 1, "max_idle_minutes": 1, "max_duration_minutes": 1, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}}`),
		"new group for group member":                   limitsEdit(t, `"wide": ["other"],`, `"wide": ["other"], "fresh": ["worker"],`) + "",
		"member added to wider group":                  limitsEdit(t, `"wide": ["other"],`, `"wide": ["other", "worker"],`),
		"wildcard rule, omitted limits":                addRule(`{"principals": ["*"], "capabilities": ["vm:read"]}`),
		"stopped_ttl_sec 0 to 3600":                    limitsEdit(t, defbot, strings.Replace(defbot, `"max_duration_minutes": 1}`, `"max_duration_minutes": 1, "stopped_ttl_sec": 3600}`, 1)),
		"stopped_ttl_sec raised":                       limitsEdit(t, ttl, `"max_duration_minutes": 1, "stopped_ttl_sec": 99999999}`),
		"max_persistent_vms raised":                    limitsEdit(t, keeperPersist, `"allow_do_not_reap": true, "max_persistent_vms": 100, "max_persistent_cores": 1, "max_persistent_memory_gib": 1}`),
		"max_persistent_vms unlimited":                 limitsEdit(t, keeperPersist, `"allow_do_not_reap": true, "max_persistent_cores": 1, "max_persistent_memory_gib": 1}`),
	}
	// "new group for group member" also needs a rule for that group to matter
	refused["new group for group member"] = replaceOnce(t, refused["new group for group member"], anchor,
		`{"principals": ["group:fresh"], "capabilities": ["vm:read"], "limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}},`+"\n\t\t"+anchor)

	allowed := map[string]string{
		"stopped_ttl_sec 3600 to 0": limitsEdit(t, ttl, `"max_duration_minutes": 1}`),
		"persistent caps on a rule without do-not-reap": limitsEdit(t,
			"\"max_idle_minutes\": 10, \"max_duration_minutes\": 10}},\n\t\t{\"principals\": [\"keeper\"]",
			"\"max_idle_minutes\": 10, \"max_duration_minutes\": 10, \"max_persistent_vms\": 50}},\n\t\t{\"principals\": [\"keeper\"]"),
		"direct rule for group member within limits": addRule(`{"principals": ["worker"], "capabilities": ["vm:read"], "limits": {"max_vms": 1, "max_cores": 1, "max_memory_gib": 1, "max_storage_gib": 1, "max_idle_minutes": 1, "max_duration_minutes": 1}}`),
		"onboard new principal":                      addRule(`{"principals": ["newagent"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 4}}`),
	}
	for name, n := range refused {
		if _, err := ParsePolicy([]byte(n)); err != nil {
			t.Fatalf("%s: invalid policy: %v", name, err)
		}
		if err := CheckDelegatedPolicyChange([]byte(limitsPolicy), []byte(n), nil, []string{"opsbot"}); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	for name, n := range allowed {
		if _, err := ParsePolicy([]byte(n)); err != nil {
			t.Fatalf("%s: invalid policy: %v", name, err)
		}
		if err := CheckDelegatedPolicyChange([]byte(limitsPolicy), []byte(n), nil, []string{"opsbot"}); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// TestCheckLimitsWidenWildcard checks the limits guard on its own: a "*" rule is also caught
// by Rule 2 (it applies to admins), but the limits guard must not depend on that.
func TestCheckLimitsWidenWildcard(t *testing.T) {
	t.Parallel()
	const anchor = `{"principals": ["defbot"]`
	cases := map[string]string{
		"omitted limits": `{"principals": ["*"], "capabilities": ["vm:read"]}`,
		"gpu":            `{"principals": ["*"], "capabilities": ["vm:read"], "limits": {"max_vms": 1, "max_cores": 1, "max_memory_gib": 1, "max_storage_gib": 1, "max_idle_minutes": 1, "max_duration_minutes": 1, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}}`,
	}
	oldDoc, err := DecodePolicyDocument([]byte(limitsPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for name, rule := range cases {
		newDoc, err := DecodePolicyDocument([]byte(limitsEdit(t, anchor, rule+",\n\t\t"+anchor)))
		if err != nil {
			t.Fatal(err)
		}
		if err := checkLimitsWiden(oldDoc, newDoc); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
}
