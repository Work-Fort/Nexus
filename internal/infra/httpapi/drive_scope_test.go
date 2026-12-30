// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// openPostgresSchema opens a store in a fresh schema of the database that
// NEXUS_DB names, and drops the schema when the test ends.
func openPostgresSchema(t *testing.T) infra.Store {
	t.Helper()
	base := os.Getenv("NEXUS_DB")
	if !strings.HasPrefix(base, "postgres://") && !strings.HasPrefix(base, "postgresql://") {
		if os.Getenv("REQUIRE_POSTGRES") != "" {
			t.Fatal("REQUIRE_POSTGRES is set but NEXUS_DB is not a postgres:// URL")
		}
		t.Skip("NEXUS_DB is not a postgres:// URL")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	schema := "nexus_test_" + strings.ToLower(nxid.New())
	if _, err := admin.Exec(`CREATE SCHEMA "` + schema + `"`); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() { admin.Exec(`DROP SCHEMA "` + schema + `" CASCADE`) }) //nolint:errcheck // test cleanup
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("NEXUS_DB is not a valid URL")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	store, err := infra.Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// onEachStore runs test with scopePolicy on a new host backed by SQLite, and on
// one backed by PostgreSQL.
func onEachStore(t *testing.T, test func(t *testing.T, n *scopeNode)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		store, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		test(t, newScopeNodeOn(t, store, scopePolicy, nil))
	})
	t.Run("postgres", func(t *testing.T) {
		test(t, newScopeNodeOn(t, openPostgresSchema(t), scopePolicy, nil))
	})
}

// newVM creates a stopped VM as the local host.
func (n *scopeNode) newVM(t *testing.T, name, owner string, tags ...string) *domain.VM {
	t.Helper()
	vm, err := n.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: name, Owner: owner, Tags: tags, RootSize: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

// newDrive creates a drive as the local host; an empty owner leaves it unowned.
func (n *scopeNode) newDrive(t *testing.T, name, owner string, tags ...string) {
	t.Helper()
	if _, err := n.svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: name, Size: "1Mi", MountPath: "/mnt/" + name, Owner: owner, Tags: tags}); err != nil {
		t.Fatal(err)
	}
}

func (n *scopeNode) drive(t *testing.T, name string) domain.Drive {
	t.Helper()
	d, err := n.store.ResolveDrive(context.Background(), name)
	if err != nil {
		t.Fatalf("drive %s: %v", name, err)
	}
	return *d
}

// expect sends a request and requires the status.
func expect(t *testing.T, n *scopeNode, want int, as, method, path, body string) string {
	t.Helper()
	code, out := request(t, n, as, method, path, body)
	if code != want {
		t.Errorf("%s %s %s %s: %d %s, want %d", as, method, path, body, code, out, want)
	}
	return out
}

// refused requires a 403 whose body has each of the parts, and that the drive
// stays as it was.
func refused(t *testing.T, n *scopeNode, as, drive, method, path, body string, parts ...string) {
	t.Helper()
	before := n.drive(t, drive)
	out := expect(t, n, http.StatusForbidden, as, method, path, body)
	for _, p := range append(parts, drive) {
		if !strings.Contains(out, p) {
			t.Errorf("%s %s %s: body %s lacks %q", as, method, path, out, p)
		}
	}
	if after := n.drive(t, drive); !reflect.DeepEqual(before, after) {
		t.Errorf("refused %s %s changed the drive: %+v -> %+v", method, path, before, after)
	}
}

func listedDrives(t *testing.T, n *scopeNode, as string) []string {
	t.Helper()
	out := expect(t, n, http.StatusOK, as, "GET", "/v1/drives", "")
	var drives []struct{ Name string }
	if err := json.Unmarshal([]byte(out), &drives); err != nil {
		t.Fatalf("list: %v: %s", err, out)
	}
	names := []string{}
	for _, d := range drives {
		names = append(names, d.Name)
	}
	slices.Sort(names)
	return names
}

func attachBody(vm string, readOnly bool) string {
	b, _ := json.Marshal(map[string]any{"vm_id": vm, "read_only": readOnly})
	return string(b)
}

func createDriveBody(name string, tags ...string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "size": "1Mi", "mount_path": "/mnt/" + name, "tags": tags})
	return string(b)
}

func cloneBody(source, name string) string {
	b, _ := json.Marshal(map[string]any{"source_volume_ref": source, "name": name})
	return string(b)
}

func TestDriveScopeOwnerSelf(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newVM(t, "mine", "owning")
		n.newDrive(t, "theirs", "someone")

		expect(t, n, http.StatusCreated, "owning", "POST", "/v1/drives", createDriveBody("own"))
		if d := n.drive(t, "own"); d.Owner != "owning" {
			t.Fatalf("owner = %q, want owning", d.Owner)
		}
		expect(t, n, http.StatusOK, "owning", "GET", "/v1/drives/own", "")
		if got := listedDrives(t, n, "owning"); !slices.Equal(got, []string{"own"}) {
			t.Errorf("list = %v, want [own]", got)
		}
		expect(t, n, http.StatusOK, "owning", "PUT", "/v1/drives/own/pin-hot", `{"pin_hot":true}`)
		if !n.drive(t, "own").PinHot {
			t.Error("pin_hot not stored")
		}
		expect(t, n, http.StatusOK, "owning", "POST", "/v1/drives/own/resize", `{"size":"2Gi"}`)
		if d := n.drive(t, "own"); d.SizeBytes != 2<<30 {
			t.Errorf("size = %d, want %d", d.SizeBytes, 2<<30)
		}
		expect(t, n, http.StatusOK, "owning", "POST", "/v1/drives/own/attach", attachBody("mine", false))
		if d := n.drive(t, "own"); len(d.Attachments) != 1 {
			t.Errorf("attachments = %v, want one", d.Attachments)
		}
		expect(t, n, http.StatusOK, "owning", "POST", "/v1/drives/own/detach", "")
		if d := n.drive(t, "own"); len(d.Attachments) != 0 {
			t.Errorf("attachments = %v, want none", d.Attachments)
		}
		expect(t, n, http.StatusCreated, "owning", "POST", "/v1/drives/clone", cloneBody("own", "copy"))
		if d := n.drive(t, "copy"); d.Owner != "owning" {
			t.Errorf("clone owner = %q, want owning", d.Owner)
		}
		expect(t, n, http.StatusNoContent, "owning", "DELETE", "/v1/drives/own", "")
		expect(t, n, http.StatusNoContent, "owning", "DELETE", "/v1/drives/copy", "")

		const scope = "vm_scope"
		refused(t, n, "owning", "theirs", "GET", "/v1/drives/theirs", "", scope)
		refused(t, n, "owning", "theirs", "POST", "/v1/drives/theirs/attach", attachBody("mine", false), scope)
		refused(t, n, "owning", "theirs", "POST", "/v1/drives/theirs/detach", "", scope)
		refused(t, n, "owning", "theirs", "POST", "/v1/drives/clone", cloneBody("theirs", "stolen"), scope)
		refused(t, n, "owning", "theirs", "DELETE", "/v1/drives/theirs", "", scope)
		refused(t, n, "owning", "theirs", "PUT", "/v1/drives/theirs/pin-hot", `{"pin_hot":true}`, scope)
		refused(t, n, "owning", "theirs", "POST", "/v1/drives/theirs/stage-hot", "", scope)
		refused(t, n, "owning", "theirs", "POST", "/v1/drives/theirs/resize", `{"size":"2Gi"}`, scope)
		if got := listedDrives(t, n, "owning"); len(got) != 0 {
			t.Errorf("list = %v, want none", got)
		}
	})
}

func TestDriveScopeTags(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newVM(t, "agentvm", "someone", "agent")
		n.newDrive(t, "shared", "someone", "agent")
		n.newDrive(t, "web", "someone", "web")

		out := expect(t, n, http.StatusForbidden, "tagged", "POST", "/v1/drives", createDriveBody("plain"))
		if !strings.Contains(out, "outside your vm_scope") {
			t.Errorf("untagged create: %s", out)
		}
		out = expect(t, n, http.StatusForbidden, "owning", "POST", "/v1/drives", createDriveBody("claimed", "agent"))
		if !strings.Contains(out, "protected") {
			t.Errorf("protected tag: %s", out)
		}
		for _, name := range []string{"plain", "claimed"} {
			if _, err := n.store.ResolveDrive(context.Background(), name); err == nil {
				t.Errorf("refused create stored drive %s", name)
			}
		}

		expect(t, n, http.StatusCreated, "tagged", "POST", "/v1/drives", createDriveBody("made", "agent"))
		if d := n.drive(t, "made"); d.Owner != "tagged" || !slices.Equal(d.Tags, []string{"agent"}) {
			t.Errorf("made: owner %q tags %v", d.Owner, d.Tags)
		}
		if got := listedDrives(t, n, "tagged"); !slices.Equal(got, []string{"made", "shared"}) {
			t.Errorf("list = %v, want [made shared]", got)
		}
		for _, name := range []string{"made", "shared"} {
			expect(t, n, http.StatusOK, "tagged", "GET", "/v1/drives/"+name, "")
			expect(t, n, http.StatusOK, "tagged", "PUT", "/v1/drives/"+name+"/pin-hot", `{"pin_hot":true}`)
			expect(t, n, http.StatusOK, "tagged", "POST", "/v1/drives/"+name+"/attach", attachBody("agentvm", false))
			expect(t, n, http.StatusOK, "tagged", "POST", "/v1/drives/"+name+"/detach", "")
			expect(t, n, http.StatusNoContent, "tagged", "DELETE", "/v1/drives/"+name, "")
		}

		refused(t, n, "tagged", "web", "GET", "/v1/drives/web", "")
		refused(t, n, "tagged", "web", "POST", "/v1/drives/web/attach", attachBody("agentvm", true))
		refused(t, n, "tagged", "web", "POST", "/v1/drives/clone", cloneBody("web", "stolen"))
		refused(t, n, "tagged", "web", "DELETE", "/v1/drives/web", "")
	})
}

func TestDriveScopeReadOnlyAttach(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newVM(t, "mine", "owning")
		n.newVM(t, "theirs", "someone")
		n.newDrive(t, "state", "someone")
		if err := n.svc.AttachDrive(context.Background(), "state", "theirs"); err != nil {
			t.Fatal(err)
		}
		refused(t, n, "owning", "state", "POST", "/v1/drives/state/attach", attachBody("mine", true), "vm_scope")
		if d := n.drive(t, "state"); len(d.Attachments) != 1 {
			t.Errorf("attachments = %v, want only the owner's", d.Attachments)
		}
	})
}

func TestDriveScopeDetachedDrive(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		ctx := context.Background()
		n.newVM(t, "mine", "owning")
		n.newVM(t, "agentvm", "someone", "agent")
		old := n.newVM(t, "old", "someone")
		n.newDrive(t, "left", "someone")
		if err := n.svc.AttachDrive(ctx, "left", old.ID); err != nil {
			t.Fatal(err)
		}
		if err := n.svc.DeleteVM(ctx, old.ID); err != nil {
			t.Fatal(err)
		}
		if d := n.drive(t, "left"); d.Attached() || d.Owner != "someone" {
			t.Fatalf("after VM delete: %+v", d)
		}
		for as, vm := range map[string]string{"owning": "mine", "tagged": "agentvm"} {
			for _, readOnly := range []bool{false, true} {
				refused(t, n, as, "left", "POST", "/v1/drives/left/attach", attachBody(vm, readOnly), "vm_scope")
			}
			refused(t, n, as, "left", "POST", "/v1/drives/clone", cloneBody("left", "stolen"), "vm_scope")
			refused(t, n, as, "left", "DELETE", "/v1/drives/left", "", "vm_scope")
		}
		expect(t, n, http.StatusOK, "unscoped", "POST", "/v1/drives/left/attach", attachBody("mine", false))
		if d := n.drive(t, "left"); len(d.Attachments) != 1 {
			t.Errorf("attachments = %v, want one", d.Attachments)
		}
	})
}

func TestDriveScopeUnownedDrive(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newVM(t, "mine", "owning")
		n.newVM(t, "agentvm", "someone", "agent")
		// A matching tag does not give an unowned drive to anyone.
		n.newDrive(t, "orphan", "", "agent")
		n.newDrive(t, "owned", "owning", "agent")
		if d := n.drive(t, "orphan"); d.Owner != "" {
			t.Fatalf("owner = %q, want none", d.Owner)
		}
		for as, vm := range map[string]string{"owning": "mine", "tagged": "agentvm", "unscoped": "mine"} {
			parts := []string{"no owner", "set-owner"}
			refused(t, n, as, "orphan", "GET", "/v1/drives/orphan", "", parts...)
			refused(t, n, as, "orphan", "POST", "/v1/drives/orphan/attach", attachBody(vm, true), parts...)
			refused(t, n, as, "orphan", "POST", "/v1/drives/clone", cloneBody("orphan", "stolen"), parts...)
			refused(t, n, as, "orphan", "DELETE", "/v1/drives/orphan", "", parts...)
			if got := listedDrives(t, n, as); !slices.Equal(got, []string{"owned"}) {
				t.Errorf("%s list = %v, want [owned]", as, got)
			}
		}
		expect(t, n, http.StatusOK, "root", "GET", "/v1/drives/orphan", "")
		if got := listedDrives(t, n, "root"); !slices.Equal(got, []string{"orphan", "owned"}) {
			t.Errorf("root list = %v", got)
		}
	})
}

func TestDriveScopeAssignOwner(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newDrive(t, "orphan", "")
		for _, as := range []string{"unscoped", "owning"} {
			out := expect(t, n, http.StatusForbidden, as, "PUT", "/v1/drives/orphan/owner", `{"owner":"owning"}`)
			if !strings.Contains(out, "node:admin") {
				t.Errorf("%s set owner: %s", as, out)
			}
		}
		before := n.drive(t, "orphan")
		if before.Owner != "" {
			t.Fatalf("a refused request assigned owner %q", before.Owner)
		}
		for _, body := range []string{`{"owner":""}`, `{"owner":"  "}`} {
			expect(t, n, http.StatusBadRequest, "root", "PUT", "/v1/drives/orphan/owner", body)
		}
		if after := n.drive(t, "orphan"); !reflect.DeepEqual(before, after) {
			t.Errorf("empty owner changed the drive: %+v", after)
		}

		out := expect(t, n, http.StatusOK, "root", "PUT", "/v1/drives/orphan/owner", `{"owner":"owning","tags":["web"]}`)
		var got struct {
			Owner string
			Tags  []string
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil || got.Owner != "owning" || !slices.Equal(got.Tags, []string{"web"}) {
			t.Errorf("response %s (%v)", out, err)
		}
		if d := n.drive(t, "orphan"); d.Owner != "owning" || !slices.Equal(d.Tags, []string{"web"}) {
			t.Errorf("stored: owner %q tags %v", d.Owner, d.Tags)
		}
		expect(t, n, http.StatusOK, "owning", "GET", "/v1/drives/orphan", "")
		expect(t, n, http.StatusNoContent, "owning", "DELETE", "/v1/drives/orphan", "")
	})
}

func TestDriveScopeMCP(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newDrive(t, "orphan", "")
		call := func(as, tool, args string) (bool, string) {
			t.Helper()
			out := mcpCall(t, n, as, "tools/call", `{"name":"`+tool+`","arguments":`+args+`}`)
			return strings.Contains(out, `"isError":true`), out
		}
		if isErr, out := call("unscoped", "drive_get", `{"id":"orphan"}`); !isErr ||
			!strings.Contains(out, "forbidden") || !strings.Contains(out, "no owner") {
			t.Errorf("unscoped drive_get: %s", out)
		}
		const set = `{"id":"orphan","owner":"owning","tags":["web"]}`
		if isErr, out := call("owning", "drive_set_owner", set); !isErr || !strings.Contains(out, "forbidden") {
			t.Errorf("owning drive_set_owner: %s", out)
		}
		if d := n.drive(t, "orphan"); d.Owner != "" || len(d.Tags) != 0 {
			t.Errorf("refused drive_set_owner changed the drive: %+v", d)
		}
		if isErr, out := call("root", "drive_set_owner", set); isErr {
			t.Errorf("root drive_set_owner: %s", out)
		}
		if d := n.drive(t, "orphan"); d.Owner != "owning" || !slices.Equal(d.Tags, []string{"web"}) {
			t.Errorf("stored: owner %q tags %v", d.Owner, d.Tags)
		}
		if isErr, out := call("owning", "drive_get", `{"id":"orphan"}`); isErr {
			t.Errorf("owning drive_get: %s", out)
		}
	})
}

// A VM's snapshots and export copy its drives, so they need each drive in
// scope, not only the VM.
func TestDriveScopeVMCopiesDrives(t *testing.T) {
	onEachStore(t, func(t *testing.T, n *scopeNode) {
		n.newVM(t, "mine", "owning")
		n.newDrive(t, "theirs", "someone")
		expect(t, n, http.StatusCreated, "owning", "POST", "/v1/vms/mine/snapshots", `{"name":"before"}`)
		expect(t, n, http.StatusOK, "owning", "POST", "/v1/vms/mine/export", "")

		if err := n.svc.AttachDriveWithOptions(context.Background(), "theirs", "mine",
			app.AttachDriveOptions{ReadOnly: true}); err != nil {
			t.Fatal(err)
		}
		refused(t, n, "owning", "theirs", "POST", "/v1/vms/mine/snapshots", `{"name":"after"}`, "vm_scope")
		refused(t, n, "owning", "theirs", "POST", "/v1/vms/mine/export", "", "vm_scope")
		out := expect(t, n, http.StatusOK, "owning", "GET", "/v1/vms/mine/snapshots", "")
		if strings.Contains(out, `"after"`) {
			t.Errorf("refused snapshot exists: %s", out)
		}
	})
}
