// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const snapshotAdminPolicy = `{
	"groups": {
		"root":      ["kaz"],
		"ops":       ["opsbot"],
		"snapadmin": ["backupbot"],
		"agents":    ["builder"],
	},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate", "key:admin"]},
		{"principals": ["group:snapadmin"], "capabilities": ["drive:snapshot-admin"]},
		{"principals": ["group:agents"], "capabilities": ["drive:create"], "vm_scope": {"owner": "self"}},
	],
}`

// A delegated admin can neither grant drive:snapshot-admin nor change who
// holds it (rule 5 of docs/drive-snapshots-design.md).
func TestDelegatedAdminCannotGrantSnapshotAdmin(t *testing.T) {
	t.Parallel()
	edit := func(old, new string) string { return strings.Replace(snapshotAdminPolicy, old, new, 1) }
	refused := map[string]string{
		"grant to agents": edit(`"capabilities": ["drive:create"]`, `"capabilities": ["drive:create", "drive:snapshot-admin"]`),
		"new rule":        edit(`"nexus": [`, `"nexus": [{"principals": ["opsbot"], "capabilities": ["drive:snapshot-admin"]},`),
		"join holders":    edit(`"snapadmin": ["backupbot"]`, `"snapadmin": ["backupbot", "builder"]`),
		"drop the rule":   edit(`{"principals": ["group:snapadmin"], "capabilities": ["drive:snapshot-admin"]},`, ``),
	}
	for name, n := range refused {
		if err := CheckDelegatedPolicyChange([]byte(snapshotAdminPolicy), []byte(n), nil); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
	ok := edit(`"agents":    ["builder"]`, `"agents":    ["builder", "tester"]`)
	if err := CheckDelegatedPolicyChange([]byte(snapshotAdminPolicy), []byte(ok), nil); err != nil {
		t.Errorf("ordinary change refused: %v", err)
	}
}

func TestDriveSnapshotAdminAccess(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(snapshotAdminPolicy))
	if err != nil {
		t.Fatal(err)
	}
	p := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	if a := pe.DriveSnapshotAdminAccess(p("backupbot")); !a.Allows("builder", nil) {
		t.Error("snapshot admin can't reach a drive")
	}
	if a := pe.DriveSnapshotAdminAccess(p("kaz")); !a.Operator() {
		t.Error("\"*\" doesn't imply drive:snapshot-admin")
	}
	// The agent's drive:create scope covers its own drive, but that is not
	// drive:snapshot-admin.
	if a := pe.DriveSnapshotAdminAccess(p("builder")); a.Allows("builder", nil) {
		t.Error("an agent may administer its own drive's snapshots")
	}
	// A caller that no rule scopes and none grants the capability gets nothing.
	if a := pe.DriveSnapshotAdminAccess(p("opsbot")); a.Allows("builder", nil) {
		t.Error("a delegated admin may administer snapshots")
	}

	caps := func(method, path string) []string { c, _ := capabilitiesForHTTP(method, path); return c }
	if got := caps(http.MethodDelete, "/v1/drive-snapshots/x"); !slices.Equal(got, []string{CapDriveSnapshotAdmin, "node:admin"}) {
		t.Errorf("DELETE caps = %v", got)
	}
	if got := caps(http.MethodPost, "/v1/drive-snapshots/x/restore"); !slices.Equal(got, []string{"drive:create"}) {
		t.Errorf("restore caps = %v", got)
	}
	if ok, _ := pe.Evaluate(p("builder"), http.MethodDelete, "/v1/drive-snapshots/x"); ok {
		t.Error("an agent may DELETE a drive snapshot")
	}
	if ok, _ := pe.Evaluate(p("backupbot"), http.MethodDelete, "/v1/drive-snapshots/x"); !ok {
		t.Error("a snapshot admin may not DELETE a drive snapshot")
	}
}
