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
			{"principals": ["group:admin"], "capabilities": ["*"], "limits": {"gpu": true}},
			{"principals": ["group:operators"], "capabilities": ["vm:launch", "build:submit"], "limits": {"max_vms": 2, "max_cores": 8, "max_memory_gib": 32, "gpu": false}},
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
			{"name": "admin key admin", "username": "alice", "capability": "key:admin", "gpu": true, "expect": "allow"},
			{"name": "builder within quota", "username": "builder", "capability": "vm:launch", "vms": 2, "cores": 8, "memory_gib": 32, "expect": "allow"},
			{"name": "builder gpu denied", "username": "builder", "capability": "vm:launch", "gpu": true, "expect": "deny"},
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
