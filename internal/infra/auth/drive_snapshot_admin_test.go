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
		if err := CheckDelegatedPolicyChange([]byte(snapshotAdminPolicy), []byte(n), nil, nil); !errors.Is(err, ErrDelegatedPolicyChange) {
			t.Errorf("%s: err = %v, want ErrDelegatedPolicyChange", name, err)
		}
	}
	ok := edit(`"agents":    ["builder"]`, `"agents":    ["builder", "tester"]`)
	if err := CheckDelegatedPolicyChange([]byte(snapshotAdminPolicy), []byte(ok), nil, nil); err != nil {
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
	// A drive's snapshot space is for snapshot admins too.
	if got := caps(http.MethodPut, "/v1/drives/x/snapshot-space"); !slices.Equal(got, []string{CapDriveSnapshotAdmin, "node:admin"}) {
		t.Errorf("snapshot-space caps = %v", got)
	}
	if got := caps(http.MethodPut, "/v1/drives/x/pin-hot"); !slices.Equal(got, []string{"drive:create"}) {
		t.Errorf("pin-hot caps = %v", got)
	}
	if ok, _ := pe.Evaluate(p("builder"), http.MethodPut, "/v1/drives/x/snapshot-space"); ok {
		t.Error("an agent may set its drive's snapshot space")
	}
	if ok, _ := pe.Evaluate(p("backupbot"), http.MethodPut, "/v1/drives/x/snapshot-space"); !ok {
		t.Error("a snapshot admin may not set a drive's snapshot space")
	}
}

// A schedule change needs drive:snapshot-admin covering every drive its
// selector names; a selector for every drive needs an unscoped rule
// (docs/drive-snapshots-design.md, rule 4).
func TestDriveScheduleSelectorAccess(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["tagadmin"], "capabilities": ["drive:snapshot-admin"], "vm_scope": {"tags": ["state", "data"]}},
		{"principals": ["selfadmin"], "capabilities": ["drive:snapshot-admin"], "vm_scope": {"owner": "self"}},
		{"principals": ["wide"], "capabilities": ["drive:snapshot-admin"]},
		{"principals": ["agent"], "capabilities": ["drive:create"], "vm_scope": {"owner": "self"}},
		{"principals": ["root"], "capabilities": ["*"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }
	type sel struct {
		owner string
		tags  []string
		all   bool
	}
	cases := []struct {
		who  string
		sel  sel
		want bool
	}{
		{"tagadmin", sel{tags: []string{"state"}}, true},
		{"tagadmin", sel{tags: []string{"state", "data"}}, true},
		{"tagadmin", sel{tags: []string{"state", "other"}}, false},
		{"tagadmin", sel{owner: "alice"}, false},
		{"tagadmin", sel{all: true}, false},
		{"selfadmin", sel{owner: "selfadmin"}, true},
		{"selfadmin", sel{owner: "alice"}, false},
		{"selfadmin", sel{owner: "selfadmin", tags: []string{"state"}}, false},
		{"wide", sel{all: true}, true},
		{"wide", sel{owner: "alice", tags: []string{"x"}}, true},
		{"root", sel{all: true}, true},
		{"agent", sel{owner: "agent"}, false},
	}
	for _, c := range cases {
		a := pe.DriveSnapshotAdminAccess(p(c.who))
		if got := a.CoversDriveSelector(c.sel.owner, c.sel.tags, c.sel.all); got != c.want {
			t.Errorf("%s covers %+v = %v, want %v", c.who, c.sel, got, c.want)
		}
	}

	read := pe.DriveAccess(p("agent"), "drive:create")
	if !read.TouchesDriveSelector("agent", nil, false) || !read.TouchesDriveSelector("", nil, true) {
		t.Error("an agent can't read the schedules that cover its drives")
	}
	if read.TouchesDriveSelector("alice", []string{"state"}, false) {
		t.Error("an agent reads another owner's schedule")
	}

	caps := func(method, path string) []string { c, _ := capabilitiesForHTTP(method, path); return c }
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		path := "/v1/drive-snapshot-schedules/x"
		if m == http.MethodPost {
			path = "/v1/drive-snapshot-schedules"
		}
		if got := caps(m, path); !slices.Equal(got, []string{CapDriveSnapshotAdmin, "node:admin"}) {
			t.Errorf("%s %s caps = %v", m, path, got)
		}
	}
	if ok, _ := pe.Evaluate(p("agent"), http.MethodPost, "/v1/drive-snapshot-schedules"); ok {
		t.Error("an agent may create a schedule")
	}
}
