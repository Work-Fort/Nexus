// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// runsAsAllowed are the operations that leave a VM as it is, so the identity
// that runs in it may still carry them out.
var runsAsAllowed = map[string]bool{
	"exec-vm": true, "exec-stream-vm": true, "heartbeat-vm": true, "export-vm": true,
	"create-snapshot": true, "clone-snapshot": true, "clone-drive": true, "": true,
}

// aclOnlyPolicy has no nexus rules: no vm_scope applies to anyone.
const aclOnlyPolicy = `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["*"]}]}`

func setRunsAs(t *testing.T, n *scopeNode, vm, runsAs string) {
	t.Helper()
	if _, err := n.svc.UpdateRunsAs(context.Background(), vm, runsAs); err != nil {
		t.Fatal(err)
	}
}

func TestRunsAsOnEveryRoute(t *testing.T) {
	t.Parallel()
	callers := []struct {
		as, policy, tag string
		vmRoutesOnly    bool // an acl rule opens only /v1/vms/*
	}{
		{as: "root", policy: scopePolicy, tag: "web"},
		{as: "unscoped", policy: scopePolicy, tag: "web"},
		{as: "by-acl", policy: scopePolicy, tag: "web", vmRoutesOnly: true},
		{as: "tagged", policy: scopePolicy, tag: "agent"},
		{as: "anyone", policy: aclOnlyPolicy, tag: "web"},
	}
	for _, remote := range []bool{false, true} {
		where := "local"
		if remote {
			where = "forwarded"
		}
		for _, caller := range callers {
			for _, r := range vmRoutes {
				if (remote && r.localOnly) || (caller.vmRoutesOnly && !strings.HasPrefix(r.path, "/v1/vms/")) {
					continue
				}
				t.Run(where+"/"+caller.as+"/"+r.method+" "+r.path+r.body, func(t *testing.T) {
					t.Parallel()
					var front, host *scopeNode
					if remote {
						host = newScopeNode(t, "", nil)
						front = newScopeNode(t, caller.policy, peerAt(host))
					} else {
						front = newScopeNode(t, caller.policy, nil)
						host = front
					}
					self := host.addVM(t, "self", "someone", r.running, caller.tag)
					setRunsAs(t, host, self.ID, caller.as)
					other := host.addVM(t, "other", "someone", r.running, caller.tag)
					setRunsAs(t, host, other.ID, caller.as+"-other")

					// Other rules of the policy may refuse too; root has every
					// right, so only runs_as can refuse it.
					notRefused := func(what string, code int, out string) {
						t.Helper()
						if strings.Contains(out, "another identity") || (caller.as == "root" && (code >= 400) != r.fails) {
							t.Errorf("%s: %d %s", what, code, out)
						}
					}
					before := storedVM(t, host, self.ID)
					path, body := r.fill("self", caller.tag)
					code, out := request(t, front, caller.as, r.method, path, body)
					if runsAsAllowed[r.op] {
						notRefused("own VM, allowed action", code, out)
						return
					}
					if code != http.StatusForbidden || !strings.Contains(out, "another identity") {
						t.Errorf("own VM: %d %s", code, out)
					}
					if after := storedVM(t, host, self.ID); !reflect.DeepEqual(before, after) {
						t.Errorf("a refused request changed the VM: %+v -> %+v", before, after)
					}

					path, body = r.fill("other", caller.tag)
					code, out = request(t, front, caller.as, r.method, path, body)
					notRefused("another identity's VM", code, out)
				})
			}
		}
	}
}

func TestRunsAsOnMCPTools(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{"vm_exec": true, "vm_export": true, "snapshot_create": true, "snapshot_clone": true, "drive_clone": true}
	for tool, calls := range mcpTools {
		calls = append([]string(nil), calls...)
		if tool == "vm_patch" {
			calls = append(calls, `{"id":"V","runs_as":""}`, `{"id":"V","runs_as":"else"}`)
		}
		for _, args := range calls {
			for _, as := range []string{"root", "unscoped"} {
				t.Run(as+"/"+tool+args, func(t *testing.T) {
					t.Parallel()
					n := newScopeNode(t, scopePolicy, nil)
					running := tool == "vm_exec" || tool == "vm_stop" || tool == "vm_sync_shell"
					vm := n.addVM(t, "self", "someone", running, "web")
					setRunsAs(t, n, vm.ID, as)
					before := storedVM(t, n, vm.ID)
					out := mcpCall(t, n, as, "tools/call", `{"name":"`+tool+`","arguments":`+strings.ReplaceAll(args, "V", "self")+`}`)
					reading := tool == "vm_env" && args == `{"id":"V"}`
					if allowed[tool] || reading {
						if strings.Contains(out, "forbidden") {
							t.Errorf("allowed action refused: %s", out)
						}
						return
					}
					if !strings.Contains(out, "another identity") {
						t.Errorf("own VM: %s", out)
					}
					if after := storedVM(t, n, vm.ID); !reflect.DeepEqual(before, after) {
						t.Errorf("a refused call changed the VM")
					}
				})
			}
		}
	}
}

func TestRunsAsSetting(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, scopePolicy, nil)
	vm := n.addVM(t, "agent-vm", "someone", true, "agent")

	// Set on a running VM, by another identity, without a restart.
	code, out := request(t, n, "root", "PATCH", "/v1/vms/agent-vm", `{"runs_as":"tagged"}`)
	if code != http.StatusOK || !strings.Contains(out, `"runs_as":"tagged"`) {
		t.Fatalf("set runs_as: %d %s", code, out)
	}
	if got := storedVM(t, n, vm.ID); got.RunsAs != "tagged" || got.State != domain.VMStateRunning {
		t.Fatalf("stored: runs_as %q, state %s", got.RunsAs, got.State)
	}
	if code, out := request(t, n, "root", "GET", "/v1/vms/agent-vm", ""); code != http.StatusOK || !strings.Contains(out, `"runs_as":"tagged"`) {
		t.Errorf("get: %d %s", code, out)
	}

	// The identity in runs_as can't change or clear it.
	for _, body := range []string{`{"runs_as":""}`, `{"runs_as":"root"}`, `{"shell":"/bin/x","runs_as":""}`} {
		if code, out := request(t, n, "tagged", "PATCH", "/v1/vms/agent-vm", body); code != http.StatusForbidden {
			t.Errorf("own identity %s: %d %s", body, code, out)
		}
	}
	if got := storedVM(t, n, vm.ID); got.RunsAs != "tagged" || got.Shell != "" {
		t.Errorf("a refused request changed the VM: %+v", got)
	}

	// Setting it needs vm:launch for the VM.
	if code, out := request(t, n, "owning", "PATCH", "/v1/vms/agent-vm", `{"runs_as":""}`); code != http.StatusForbidden {
		t.Errorf("outside the scope: %d %s", code, out)
	}
	if code, out := request(t, n, "root", "PATCH", "/v1/vms/agent-vm", `{"runs_as":"a b"}`); code == http.StatusOK {
		t.Errorf("invalid identity: %d %s", code, out)
	}

	// Other settings in the same request go first, and empty clears it.
	code, out = request(t, n, "root", "PATCH", "/v1/vms/agent-vm", `{"shell":"/bin/x","runs_as":""}`)
	if code != http.StatusOK || strings.Contains(out, "runs_as") {
		t.Fatalf("clear: %d %s", code, out)
	}
	if code, out := request(t, n, "tagged", "POST", "/v1/vms/agent-vm/stop", ""); code >= 400 {
		t.Errorf("without runs_as, nothing changes: %d %s", code, out)
	}

	// On create.
	code, out = request(t, n, "root", "POST", "/v1/vms", `{"name":"made","runs_as":"unscoped"}`)
	if code != http.StatusCreated || !strings.Contains(out, `"runs_as":"unscoped"`) {
		t.Fatalf("create: %d %s", code, out)
	}
	if code, out := request(t, n, "unscoped", "DELETE", "/v1/vms/made", ""); code != http.StatusForbidden {
		t.Errorf("delete own VM: %d %s", code, out)
	}
	if code, out := request(t, n, "root", "POST", "/v1/vms", `{"name":"bad","runs_as":" x"}`); code < 400 {
		t.Errorf("create with an invalid identity: %d %s", code, out)
	}
}

// The local host and cluster peers are not refused: a host checks a request
// before forwarding it.
func TestRunsAsSparesHostAndPeers(t *testing.T) {
	t.Parallel()
	policy := strings.Replace(scopePolicy, `"acls": [`,
		`"acls": [{"action": "allow", "src": ["node-b"], "methods": ["*"], "paths": ["/v1/*"]}, `, 1)
	n := newScopeNode(t, policy, nil)
	for _, name := range []string{"a", "b"} {
		vm := n.addVM(t, name, "someone", false, "web")
		setRunsAs(t, n, vm.ID, "node-b")
	}
	if code, out := request(t, n, "", "DELETE", "/v1/vms/a", ""); code >= 400 {
		t.Errorf("local host: %d %s", code, out)
	}
	if code, out := request(t, n, "", "DELETE", "/v1/vms/b", "", testCertHeader, "node-b"); code >= 400 {
		t.Errorf("cluster peer: %d %s", code, out)
	}
}

func TestRunsAsNotCopied(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, scopePolicy, nil)
	vm := n.addVM(t, "src", "someone", false, "web")
	setRunsAs(t, n, vm.ID, "unscoped")

	// The identity in runs_as may still clone its VM, and the clone is not
	// protected.
	if code, out := request(t, n, "unscoped", "POST", "/v1/vms/src/snapshots/snap/clone", `{"name":"copy"}`); code != http.StatusCreated || strings.Contains(out, "runs_as") {
		t.Fatalf("clone: %d %s", code, out)
	}
	if code, out := request(t, n, "unscoped", "DELETE", "/v1/vms/copy", ""); code >= 400 {
		t.Errorf("delete the clone: %d %s", code, out)
	}

	// An export does not carry it, and an import does not take one from a
	// caller who is not a cluster peer.
	code, archive := request(t, n, "root", "POST", "/v1/vms/src/export", "")
	if code != http.StatusOK {
		t.Fatalf("export: %d", code)
	}
	if manifest := readManifest(t, []byte(archive)); strings.Contains(manifest, "runs_as") {
		t.Errorf("export carries runs_as: %s", manifest)
	}
	migration := runsAsArchive(t, "moved", "unscoped")
	if code, out := request(t, n, "root", "POST", "/v1/vms/import", string(migration), "Content-Type", "application/zstd"); code != http.StatusCreated || strings.Contains(out, "runs_as") {
		t.Errorf("import by an identity: %d %s", code, out)
	}
	if code, out := request(t, n, "", "POST", "/v1/vms/import", string(runsAsArchive(t, "migrated", "unscoped")), "Content-Type", "application/zstd"); code != http.StatusCreated || !strings.Contains(out, `"runs_as":"unscoped"`) {
		t.Errorf("import by the host, as a migration does: %d %s", code, out)
	}
}

func readManifest(t *testing.T, archive []byte) string {
	t.Helper()
	zr, err := zstd.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err != nil {
			t.Fatalf("no manifest: %v", err)
		}
		if hdr.Name == "manifest.json" {
			var buf bytes.Buffer
			if _, err := buf.ReadFrom(tr); err != nil {
				t.Fatal(err)
			}
			return buf.String()
		}
	}
}

// runsAsArchive is an export archive as a migration sends it.
func runsAsArchive(t *testing.T, name, runsAs string) []byte {
	t.Helper()
	manifest, err := json.Marshal(map[string]any{"version": 1, "vm": map[string]any{
		"name": name, "image": "alpine", "runtime": "runc", "runs_as": runsAs}})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, f := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"image.tar", []byte("image")}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
