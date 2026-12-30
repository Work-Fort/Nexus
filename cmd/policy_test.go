// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunPolicyCheck(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyFile := filepath.Join(dir, "permissions.hujson")
	testsFile := filepath.Join(dir, "permissions-tests.hujson")

	policyRaw := `{
		"groups": {
			"admin": ["alice"],
			"operators": ["builder"],
		},
		"channels": {"dev": ["*"]},
		"nexus": [
			{"principals": ["group:admin"], "capabilities": ["*"], "limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}},
			{"principals": ["group:operators"], "capabilities": ["vm:launch", "build:submit"], "limits": {"max_vms": 2, "max_cores": 8, "max_memory_gib": 32, "vm_device_classes": ["device"]}},
		],
	}`
	if err := os.WriteFile(policyFile, []byte(policyRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runPolicyCheck(policyFile, "", &out); err != nil {
		t.Fatalf("syntax-only check failed: %v", err)
	}

	passTestsRaw := `{
		"tests": [
			{"name": "admin key admin", "username": "alice", "capability": "key:admin", "vm_device_classes": ["gpu"], "expect": "allow"},
			{"name": "builder within quota", "username": "builder", "capability": "vm:launch", "vms": 2, "cores": 8, "memory_gib": 32, "expect": "allow"},
			{"name": "builder gpu denied", "username": "builder", "capability": "vm:launch", "vm_device_classes": ["gpu"], "expect": "deny"},
			{"name": "builder cores exceeded", "username": "builder", "capability": "vm:launch", "cores": 16, "expect": "deny"},
		],
	}`
	if err := os.WriteFile(testsFile, []byte(passTestsRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := runPolicyCheck(policyFile, testsFile, &out); err != nil {
		t.Fatalf("passing tests failed: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ok: 4 policy test(s) passed") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	failTestsRaw := `{
		"tests": [
			{"name": "bad expectation", "username": "builder", "capability": "key:admin", "expect": "allow"},
		],
	}`
	if err := os.WriteFile(testsFile, []byte(failTestsRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runPolicyCheck(policyFile, testsFile, &out); err == nil {
		t.Fatal("expected runPolicyCheck failure on mismatched expectation")
	}
}

func TestPolicyCheckVMScope(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	policyFile, testsFile := filepath.Join(dir, "p.hujson"), filepath.Join(dir, "t.hujson")
	check := func(policy, tests string) (string, error) {
		t.Helper()
		for f, data := range map[string]string{policyFile: policy, testsFile: tests} {
			if err := os.WriteFile(f, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		err := runPolicyCheck(policyFile, testsFile, &out)
		return out.String(), err
	}
	policy := `{"nexus": [
		{"principals": ["bot"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["agent"], "owner": "self"}},
		{"principals": ["ops"], "capabilities": ["vm:launch"]},
	]}`
	out, err := check(policy, `{"tests": [
		{"username": "bot", "capability": "vm:launch", "expect": "allow"},
		{"username": "bot", "capability": "vm:launch", "vm": {"tags": ["agent"]}, "expect": "allow"},
		{"username": "bot", "capability": "vm:launch", "vm": {"owner": "bot"}, "expect": "allow"},
		{"username": "bot", "capability": "vm:launch", "vm": {"owner": "ops", "tags": ["web"]}, "expect": "deny"},
		{"username": "bot", "method": "POST", "path": "/v1/vms/x/stop", "vm": {"tags": ["agent"]}, "expect": "allow"},
		{"username": "bot", "method": "POST", "path": "/v1/vms/x/stop", "vm": {"tags": ["web"]}, "expect": "deny"},
		{"username": "ops", "capability": "vm:launch", "vm": {"tags": ["web"]}, "expect": "allow"},
	]}`)
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := check(policy, `{"tests": [{"username": "bot", "capability": "vm:launch", "vm": {"tags": ["web"]}, "expect": "allow"}]}`); err == nil {
		t.Errorf("a VM outside the scope passed: %s", out)
	}
	if _, err := check(strings.Replace(policy, `{"tags": ["agent"], "owner": "self"}`, `{}`, 1), `{"tests": []}`); err == nil {
		t.Error("an empty vm_scope passed the check")
	}
}

func TestPolicyCheckLimitFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	policyFile, testsFile := filepath.Join(dir, "p.hujson"), filepath.Join(dir, "t.hujson")
	check := func(tests string) (string, error) {
		t.Helper()
		policy := `{"nexus": [
			{"principals": ["svc"], "capabilities": ["vm:launch"], "limits": {"allow_root": true, "allow_do_not_reap": true}},
			{"principals": ["bot"], "capabilities": ["vm:launch"], "limits": {"max_vms": 1}},
		]}`
		for f, data := range map[string]string{policyFile: policy, testsFile: tests} {
			if err := os.WriteFile(f, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		err := runPolicyCheck(policyFile, testsFile, &out)
		return out.String(), err
	}
	out, err := check(`{"tests": [
		{"name": "root granted", "username": "svc", "capability": "vm:launch", "allow_root": true, "expect": "allow"},
		{"name": "root not granted", "username": "bot", "capability": "vm:launch", "allow_root": true, "expect": "deny"},
		{"name": "root, no rule", "username": "nobody", "allow_root": true, "expect": "deny"},
		{"name": "root false", "username": "bot", "capability": "vm:launch", "allow_root": false, "expect": "allow"},
		{"name": "do-not-reap granted", "username": "svc", "allow_do_not_reap": true, "expect": "allow"},
		{"name": "do-not-reap not granted", "username": "bot", "allow_do_not_reap": true, "expect": "deny"},
	]}`)
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "ok: 6 policy test(s) passed") {
		t.Errorf("unexpected output: %s", out)
	}
	if out, err := check(`{"tests": [{"username": "bot", "allow_root": true, "expect": "allow"}]}`); err == nil {
		t.Errorf("allow_root without the limit passed: %s", out)
	}
	_, err = check(`{"tests": [{"username": "svc", "alow_root": true, "expect": "allow"}]}`)
	if err == nil || !strings.Contains(err.Error(), "alow_root") {
		t.Errorf("unknown field: got %v, want an error naming it", err)
	}
}
