// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
)

// /mcp is opened by an acl rule, so that the tools are checked by the service
// alone.
const scopePolicy = `{
	"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]},
		{"action": "allow", "src": ["by-acl"], "methods": ["*"], "paths": ["/v1/vms/*"]}],
	"nexus": [
		{"principals": ["tagged"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "drive:create", "device:attach"],
			"limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "npu", "device"]}, "vm_scope": {"tags": ["agent"]}},
		{"principals": ["owning"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "drive:create", "device:attach"],
			"limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "npu", "device"]}, "vm_scope": {"owner": "self"}},
		{"principals": ["unscoped"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "drive:create", "device:attach"],
			"limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "npu", "device"]}},
		{"principals": ["reader"], "capabilities": ["build:submit"], "limits": {}},
		{"principals": ["someone"], "capabilities": ["build:submit"], "limits": {"vm_device_classes": ["gpu", "npu", "device"]}},
		{"principals": ["root"], "capabilities": ["*"], "limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "npu", "device"]}}
	]
}`

// keyIsSubject takes the API key as the caller's name. A name that starts with
// "oidc:" is a person's, as if an OIDC token had named them.
type keyIsSubject struct{}

func (keyIsSubject) ValidateAPIKey(_ context.Context, key string) (auth.Principal, error) {
	name := strings.TrimPrefix(key, auth.KeyPrefix)
	if person, ok := strings.CutPrefix(name, domain.OIDCIdentityPrefix); ok {
		return auth.Principal{Subject: person, AuthMethod: "oidc", SubjectClaim: "sub"}, nil
	}
	return auth.Principal{Subject: name, AuthMethod: "apikey"}, nil
}

// copyStorage accepts the volume operations that the noop storage refuses.
type copyStorage struct{ *storage.NoopStorage }

func (copyStorage) SendVolume(context.Context, string, io.Writer) error         { return nil }
func (copyStorage) SendVolumeSnapshot(context.Context, string, io.Writer) error { return nil }
func (copyStorage) SnapshotVolume(context.Context, string, string) error        { return nil }
func (copyStorage) RestoreVolume(context.Context, string, string) error         { return nil }
func (copyStorage) CloneVolume(context.Context, string, string) error           { return nil }
func (copyStorage) DeleteVolumeSnapshot(context.Context, string) error          { return nil }
func (c copyStorage) ReceiveVolume(_ context.Context, _ string, r io.Reader, _ uint64) error {
	_, err := io.Copy(io.Discard, r)
	return err
}

// testCertHeader names the client certificate that a test request presents.
const testCertHeader = "X-Test-Cert"

func withTestCert(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cn := r.Header.Get(testCertHeader); cn != "" {
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: cn}}}}}
			r.Header.Del(testCertHeader)
		}
		next.ServeHTTP(w, r)
	})
}

// certTransport presents a client certificate, as a host does to its peers.
type certTransport struct {
	cn   string
	base http.RoundTripper
}

func (c certTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(testCertHeader, c.cn)
	return c.base.RoundTrip(r)
}

type scopeNode struct {
	svc   *app.VMService
	store infra.Store
	srv   *httptest.Server
	dir   string
}

// newScopeNode starts a host. Without a policy it trusts every caller, as a
// host does its peers.
func newScopeNode(t *testing.T, policy string, fwd httpapi.VMPeerResolver) *scopeNode {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return newScopeNodeOn(t, store, policy, fwd)
}

// newScopeNodeOn is newScopeNode on an open store, which the caller closes.
func newScopeNodeOn(t *testing.T, store infra.Store, policy string, fwd httpapi.VMPeerResolver) *scopeNode {
	t.Helper()
	vols, err := storage.NewNoop(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n := &scopeNode{store: store, dir: t.TempDir()}
	n.svc = app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc", VMLogDir: n.dir}),
		app.WithStorage(store, copyStorage{vols}), app.WithSnapshotStore(store), app.WithDeviceStore(store), app.WithTemplateStore(store),
		app.WithKeyedStore(store))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, n.svc, health, fwd)
	mux.Handle("/mcp", nexusmcp.NewHandler(n.svc, health))
	var h http.Handler = mux
	if policy != "" {
		pe, err := auth.ParsePolicy([]byte(policy))
		if err != nil {
			t.Fatal(err)
		}
		n.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
		h = withTestCert(auth.Middleware(auth.MiddlewareConfig{APIKeys: keyIsSubject{}, Policy: pe, AllowLoopback: true,
			MTLS: auth.MTLSConfig{Enabled: true, SANSuffix: "agents.example.net"}}, mux))
	}
	n.srv = httptest.NewServer(h)
	t.Cleanup(n.srv.Close)
	return n
}

// scopeSecret is the env value every test VM carries. Upper case and
// underscores keep it out of generated VM IDs, which are lower-case base 32.
const scopeSecret = "SECRET_ENV_VALUE_1"

// envShown reports whether a VM JSON body carries the secret in its env field.
func envShown(t *testing.T, body string) bool {
	t.Helper()
	var vm struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(body), &vm); err != nil {
		t.Fatalf("decode VM %s: %v", body, err)
	}
	return vm.Env["TOKEN"] == scopeSecret
}

// addVM creates a VM with a drive, a device, a snapshot and a log line.
func (n *scopeNode) addVM(t *testing.T, name, owner string, running bool, tags ...string) *domain.VM {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	vm, err := n.svc.CreateVM(ctx, domain.CreateVMParams{Name: name, Owner: owner, Tags: tags, MemoryMiB: 512,
		RootSize: 1 << 30, Env: map[string]string{"TOKEN": scopeSecret}})
	must(err)
	for _, d := range []string{"-on", "-off"} {
		_, err = n.svc.CreateDrive(ctx, domain.CreateDriveParams{Name: name + d, Size: "1Mi", MountPath: "/m" + d, Owner: owner, Tags: tags})
		must(err)
		_, err = n.svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: name + "-dev" + d, HostPath: "vendor.example/npu=" + name + d})
		must(err)
	}
	_, err = n.svc.CreateSnapshot(ctx, vm.ID, "snap")
	must(err)
	must(n.svc.AttachDrive(ctx, name+"-on", vm.ID))
	must(n.svc.AttachDevice(ctx, name+"-dev-on", vm.ID))
	if running {
		must(n.svc.StartVM(ctx, vm.ID))
		_, err = n.svc.SetTags(ctx, vm.ID, tags)
		must(err)
	}
	must(os.WriteFile(filepath.Join(n.dir, vm.ID+".log"), []byte("a log line\n"), 0o600))
	return vm
}

func request(t *testing.T, n *scopeNode, as, method, path, body string, hdr ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, n.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if as != "" {
		req.Header.Set("Authorization", "Bearer "+auth.KeyPrefix+as)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := n.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

type scopeRoute struct {
	op, method, path, body string
	running                bool // needs a running VM
	localOnly              bool // not forwarded to other hosts
	cloned                 bool // creates a VM without tags
	fails                  bool // admitted, but fails on this test's host
}

// vmRoutes is every route that acts on an existing VM or reads its logs. V is
// the VM's name.
var vmRoutes = []scopeRoute{
	{op: "delete-vm", method: "DELETE", path: "/v1/vms/V"},
	{op: "start-vm", method: "POST", path: "/v1/vms/V/start"},
	{op: "stop-vm", method: "POST", path: "/v1/vms/V/stop", running: true},
	{op: "pause-vm", method: "POST", path: "/v1/vms/V/pause", running: true},
	{op: "resume-vm", method: "POST", path: "/v1/vms/V/resume", running: true},
	{op: "hold-vm", method: "POST", path: "/v1/vms/V/hold"},
	{op: "release-vm", method: "DELETE", path: "/v1/vms/V/hold"},
	{op: "interrupt-vm", method: "POST", path: "/v1/vms/V/interrupt", running: true},
	{op: "exec-vm", method: "POST", path: "/v1/vms/V/exec", body: `{"cmd":["id"]}`, running: true},
	{op: "exec-stream-vm", method: "POST", path: "/v1/vms/V/exec/stream", body: `{"cmd":["id"]}`, running: true},
	{op: "patch-vm", method: "PATCH", path: "/v1/vms/V", body: `{"shell":"/bin/x"}`},
	{op: "patch-vm", method: "PATCH", path: "/v1/vms/V", body: `{"stop_grace_sec":60}`},
	{op: "patch-vm", method: "PATCH", path: "/v1/vms/V", body: `{"root_size":"3G"}`},
	{op: "update-restart-policy", method: "PUT", path: "/v1/vms/V/restart-policy", body: `{"restart_policy":"always","restart_strategy":"fixed"}`},
	{op: "update-health-check", method: "PUT", path: "/v1/vms/V/health-check", body: `{"http":{"port":80}}`},
	{op: "update-health-check", method: "PUT", path: "/v1/vms/V/health-check", body: `{"command":["true"]}`},
	{op: "update-env", method: "PUT", path: "/v1/vms/V/env", body: `{"env":{"A":"b"}}`},
	{op: "patch-env", method: "PATCH", path: "/v1/vms/V/env", body: `{"set":{"A":"b"}}`},
	{op: "update-shares", method: "PUT", path: "/v1/vms/V/shares", body: `{"shares":[]}`},
	{op: "patch-shares", method: "PATCH", path: "/v1/vms/V/shares", body: `{"remove":["none"]}`},
	{op: "update-image", method: "PUT", path: "/v1/vms/V/image", body: `{"image":"other"}`},
	{op: "update-resources", method: "PUT", path: "/v1/vms/V/resources", body: `{"cores":2}`},
	{op: "update-tags", method: "PUT", path: "/v1/vms/V/tags", body: `{"tags":["TAGS","extra"]}`},
	{op: "sync-vm-shell", method: "POST", path: "/v1/vms/V/sync-shell", running: true, fails: true},
	{op: "heartbeat-vm", method: "POST", path: "/v1/vms/V/heartbeat", running: true},
	{op: "export-vm", method: "POST", path: "/v1/vms/V/export"},
	{op: "migrate-vm", method: "POST", path: "/v1/vms/V/migrate", body: `{"target_node":"nowhere"}`, fails: true},
	{op: "create-snapshot", method: "POST", path: "/v1/vms/V/snapshots", body: `{"name":"new"}`},
	{op: "delete-snapshot", method: "DELETE", path: "/v1/vms/V/snapshots/snap"},
	{op: "restore-snapshot", method: "POST", path: "/v1/vms/V/snapshots/snap/restore"},
	{op: "clone-snapshot", method: "POST", path: "/v1/vms/V/snapshots/snap/clone", body: `{"name":"clone"}`, cloned: true},
	{op: "attach-drive", method: "POST", path: "/v1/drives/V-off/attach", body: `{"vm_id":"V"}`, localOnly: true},
	{op: "detach-drive", method: "POST", path: "/v1/drives/V-on/detach", localOnly: true},
	{op: "clone-drive", method: "POST", path: "/v1/drives/clone", body: `{"source_volume_ref":"V-on","name":"copy","tags":["TAGS"]}`, localOnly: true},
	{op: "attach-device", method: "POST", path: "/v1/devices/V-dev-off/attach", body: `{"vm_id":"V"}`, localOnly: true},
	{op: "detach-device", method: "POST", path: "/v1/devices/V-dev-on/detach", localOnly: true},
	{op: "", method: "GET", path: "/v1/vms/V/console", running: true, fails: true},
	// Not an upgrade, so an admitted request fails.
	{op: "", method: "GET", path: "/v1/vms/V/exec/stream", running: true, fails: true},
	{op: "", method: "GET", path: "/v1/vms/V/logs"},
	{op: "", method: "GET", path: "/v1/vms/V/logs?follow=true"},
}

// otherOps are the remaining operations: reads that hide env at most, creation,
// and what does not act on one VM.
var otherOps = []string{
	"create-vm", "list-vms", "get-vm", "import-vm", "list-snapshots", "list-host-shares",
	// Operators only (node:admin), never by vm_scope.
	"set-vm-owner",
	// Only for the VM's creator (TestLaunchOnlyCannotDelegateExec).
	"create-exec-token", "revoke-exec-token", "revoke-exec-tokens",
	// Keyed creates; the VM cleanup checks vm_scope like delete-vm.
	"keyed-create-drive", "keyed-create-vm", "keyed-conditional-delete-drive", "keyed-conditional-delete-vm",
	// Host-local drive credentials act on a drive, not a VM.
	"enroll-drive-credential", "get-drive-credential", "retire-drive-credential", "protect-drive-credential",
	"create-drive", "list-drives", "get-drive", "delete-drive", "set-drive-pin-hot", "resize-drive", "stage-drive-hot", "set-drive-owner",
	"list-drive-snapshots", "create-drive-snapshot", "get-drive-snapshot", "restore-drive-snapshot", "rollback-drive-snapshot",
	"update-drive-snapshot", "delete-drive-snapshot", "set-drive-snapshot-space",
	"list-drive-snapshot-schedules", "create-drive-snapshot-schedule", "get-drive-snapshot-schedule",
	"update-drive-snapshot-schedule", "delete-drive-snapshot-schedule",
	"create-device", "list-devices", "get-device", "delete-device",
	"create-template", "list-templates", "get-template", "update-template", "delete-template",
	"reset-network", "prometheus-targets", "reconcile-node", "get-node-publish", "set-node-publish",
	"create-network", "list-networks", "get-network", "update-network-policy", "delete-network", "vpn-status",
}

func TestVMScopeTableCoversEveryRoute(t *testing.T) {
	health := app.NewHealthService()
	defer health.Stop()
	rec := httptest.NewRecorder()
	httpapi.NewHandler(app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}), health).
		ServeHTTP(rec, httptest.NewRequest("GET", "/openapi.json", nil))
	var spec struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &spec); err != nil || len(spec.Paths) == 0 {
		t.Fatalf("read spec: %v", err)
	}
	for path, ops := range spec.Paths {
		for method, op := range ops {
			known := slices.Contains(otherOps, op.OperationID) ||
				slices.ContainsFunc(vmRoutes, func(r scopeRoute) bool { return r.op == op.OperationID })
			if !known {
				t.Errorf("%s %s (%s) is not covered: add it to vmRoutes if it acts on a VM", method, path, op.OperationID)
			}
		}
	}
}

// callers are the identities with a scope, and the owner and tag that put a VM
// in it.
var scopedCallers = []struct{ as, owner, tag string }{
	{"tagged", "someone", "agent"},
	{"owning", "owning", "web"},
}

func (r scopeRoute) fill(vm, tag string) (path, body string) {
	return strings.ReplaceAll(r.path, "V", vm),
		strings.ReplaceAll(strings.ReplaceAll(r.body, "TAGS", tag), "V", vm)
}

func storedVM(t *testing.T, n *scopeNode, id string) domain.VM {
	t.Helper()
	vm, err := n.store.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("VM is gone: %v", err)
	}
	return *vm
}

func TestVMScopeOnEveryRoute(t *testing.T) {
	t.Parallel()
	for _, remote := range []bool{false, true} {
		where := "local"
		if remote {
			where = "forwarded"
		}
		for _, caller := range scopedCallers {
			for _, r := range vmRoutes {
				if remote && r.localOnly {
					continue
				}
				t.Run(where+"/"+caller.as+"/"+r.method+" "+r.path+r.body, func(t *testing.T) {
					t.Parallel()
					var front, host *scopeNode
					if remote {
						// The VMs' host trusts everyone, so only the front can refuse.
						host = newScopeNode(t, "", nil)
						front = newScopeNode(t, scopePolicy, peerAt(host))
					} else {
						front = newScopeNode(t, scopePolicy, nil)
						host = front
					}
					host.addVM(t, "inside", caller.owner, r.running, caller.tag)
					outside := host.addVM(t, "outside", "someone", r.running, "web")

					before := storedVM(t, host, outside.ID)
					path, body := r.fill("outside", "web")
					if code, out := request(t, front, caller.as, r.method, path, body); code != http.StatusForbidden {
						t.Errorf("out of scope: %d %s", code, out)
					}
					for _, hdr := range []string{httpapi.HeaderForwardedBy, httpapi.HeaderVia} {
						code, out := request(t, front, caller.as, r.method, path, body, hdr, "node-x")
						want := http.StatusForbidden
						if remote {
							want = http.StatusNotFound // answered for this host only
						}
						// exec/stream reports a missing VM inside the stream, console as 400.
						if code != want && (!remote || strings.Contains(out, scopeSecret) || strings.Contains(out, "a log line")) {
							t.Errorf("out of scope with %s: %d %s", hdr, code, out)
						}
					}
					if after := storedVM(t, host, outside.ID); !reflect.DeepEqual(before, after) {
						t.Errorf("a refused request changed the VM: %+v -> %+v", before, after)
					}

					path, body = r.fill("inside", caller.tag)
					code, out := request(t, front, caller.as, r.method, path, body)
					wantForbidden := r.cloned && (remote || caller.as == "tagged")
					// Expanding a root size also needs to own the VM.
					wantForbidden = wantForbidden || (!remote && caller.as == "tagged" && strings.Contains(r.body, "root_size"))
					if (code == http.StatusForbidden) != wantForbidden {
						t.Errorf("in scope: %d %s", code, out)
					}
					if !wantForbidden && (code >= 400) != r.fails {
						t.Errorf("in scope: %d %s, want failure %v", code, out, r.fails)
					}
				})
			}
		}
	}
}

func peerAt(n *scopeNode) *stubForwarder {
	return &stubForwarder{selfID: "node-a", transport: n.srv.Client().Transport,
		resolveFn: func(context.Context, string) (string, error) { return n.srv.URL, nil }}
}

// mcpTools maps every tool that acts on an existing VM or reads its secrets to
// its arguments; V is the VM's name. A nil entry does neither.
var mcpTools = map[string][]string{
	"vm_delete": {`{"id":"V"}`}, "vm_start": {`{"id":"V"}`}, "vm_stop": {`{"id":"V"}`},
	"vm_pause": {`{"id":"V"}`}, "vm_resume": {`{"id":"V"}`}, "vm_hold": {`{"id":"V"}`},
	"vm_release": {`{"id":"V"}`}, "vm_interrupt": {`{"id":"V"}`},
	"vm_exec":             {`{"id":"V","cmd":"[\"id\"]"}`},
	"vm_patch":            {`{"id":"V","image":"other"}`, `{"id":"V","stop_grace_sec":60}`, `{"id":"V","root_size":"3G"}`},
	"vm_update_resources": {`{"id":"V","cores":2}`},
	"vm_restart_policy":   {`{"id":"V","restart_policy":"always","restart_strategy":"fixed"}`},
	"vm_health_check":     {`{"id":"V","check":"{\"http\":{\"port\":80}}"}`, `{"id":"V","check":"{\"command\":[\"true\"]}"}`, `{"id":"V"}`},
	"vm_sync_shell":       {`{"id":"V"}`},
	"vm_env":              {`{"id":"V"}`, `{"id":"V","env":"{\"A\":\"b\"}"}`, `{"id":"V","replace":true}`},
	"vm_export":           {`{"id":"V"}`},
	"drive_attach":        {`{"id":"V-off","vm_id":"V"}`}, "drive_detach": {`{"id":"V-on"}`},
	"drive_clone":   {`{"source_volume_ref":"V-on","name":"copy","tags":["TAGS"]}`},
	"device_attach": {`{"id":"V-dev-off","vm_id":"V"}`}, "device_detach": {`{"id":"V-dev-on"}`},
	"snapshot_create": {`{"vm_id":"V","name":"new"}`}, "snapshot_delete": {`{"vm_id":"V","id":"snap"}`},
	"snapshot_restore": {`{"vm_id":"V","id":"snap"}`}, "snapshot_clone": {`{"vm_id":"V","id":"snap","name":"clone"}`},

	"vm_create": nil, "vm_list": nil, "vm_get": nil, "vm_import": nil, "snapshot_list": nil, "health": nil,
	"drive_create": nil, "drive_list": nil, "drive_get": nil, "drive_delete": nil, "drive_pin_hot": nil, "drive_resize": nil, "drive_stage_hot": nil, "drive_set_owner": nil,
	// drive snapshots are checked on their drive's scope (internal/app tests)
	"drive_snapshot_list": nil, "drive_snapshot_get": nil, "drive_snapshot_create": nil, "drive_snapshot_restore": nil,
	"drive_snapshot_rollback": nil, "drive_snapshot_expire": nil, "drive_snapshot_delete": nil, "drive_snapshot_space": nil,
	"drive_schedule_list": nil, "drive_schedule_get": nil, "drive_schedule_create": nil, "drive_schedule_update": nil,
	"drive_schedule_pause": nil, "drive_schedule_resume": nil, "drive_schedule_delete": nil,
	"device_create": nil, "device_list": nil, "device_get": nil, "device_delete": nil,
	"template_create": nil, "template_list": nil, "template_get": nil, "template_update": nil, "template_delete": nil,
	"network_list": nil, "network_get": nil, "network_create": nil, "network_update_policy": nil, "network_delete": nil, "vpn_status": nil,
}

func mcpCall(t *testing.T, n *scopeNode, as, method, params string) string {
	t.Helper()
	session := ""
	post := func(method, params string) string {
		t.Helper()
		req, err := http.NewRequest("POST", n.srv.URL+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if as != "" {
			req.Header.Set("Authorization", "Bearer "+auth.KeyPrefix+as)
		}
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		resp, err := n.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("mcp %s: %d %s", method, resp.StatusCode, out)
		}
		session = resp.Header.Get("Mcp-Session-Id")
		return string(out)
	}
	post("initialize", `{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}`)
	return post(method, params)
}

func TestVMScopeOnEveryMCPTool(t *testing.T) {
	t.Parallel()
	const refused = "forbidden"
	if !strings.Contains(domain.ErrForbidden.Error(), refused) {
		t.Fatalf("ErrForbidden = %q", domain.ErrForbidden)
	}
	var list struct {
		Result struct {
			Tools []struct{ Name string }
		}
	}
	if err := json.Unmarshal([]byte(mcpCall(t, newScopeNode(t, scopePolicy, nil), "root", "tools/list", `{}`)), &list); err != nil || len(list.Result.Tools) == 0 {
		t.Fatalf("list tools: %v", err)
	}
	for _, tool := range list.Result.Tools {
		if _, ok := mcpTools[tool.Name]; !ok {
			t.Errorf("tool %s is not covered: add it to mcpTools", tool.Name)
		}
	}
	for tool, calls := range mcpTools {
		for _, args := range calls {
			for _, caller := range scopedCallers {
				t.Run(caller.as+"/"+tool+args, func(t *testing.T) {
					t.Parallel()
					n := newScopeNode(t, scopePolicy, nil)
					running := tool == "vm_exec" || tool == "vm_stop" || tool == "vm_sync_shell" ||
						tool == "vm_pause" || tool == "vm_resume" || tool == "vm_interrupt"
					n.addVM(t, "inside", caller.owner, running, caller.tag)
					outside := n.addVM(t, "outside", "someone", running, "web")
					before := storedVM(t, n, outside.ID)
					call := func(vm string) string {
						return mcpCall(t, n, caller.as, "tools/call", `{"name":"`+tool+`","arguments":`+strings.ReplaceAll(strings.ReplaceAll(args, "TAGS", caller.tag), "V", vm)+`}`)
					}
					if out := call("outside"); !strings.Contains(out, refused) || strings.Contains(out, scopeSecret) {
						t.Errorf("out of scope: %s", out)
					}
					if after := storedVM(t, n, outside.ID); !reflect.DeepEqual(before, after) {
						t.Errorf("a refused call changed the VM")
					}
					wantRefused := caller.as == "tagged" && (tool == "snapshot_clone" || strings.Contains(args, "root_size"))
					if out := call("inside"); strings.Contains(out, refused) != wantRefused {
						t.Errorf("in scope: %s", out)
					}
				})
			}
		}
	}
}

func TestVMSecretsHiddenOutsideScope(t *testing.T) {
	t.Parallel()
	host := newScopeNode(t, "", nil)
	front := newScopeNode(t, scopePolicy, &fetchingForwarder{stubForwarder: peerAt(host), host: host})
	for _, n := range []*scopeNode{front, host} {
		prefix := "near-"
		if n == host {
			prefix = "far-"
		}
		n.addVM(t, prefix+"agent", "someone", false, "agent")
		n.addVM(t, prefix+"owned", "owning", false, "web")
		n.addVM(t, prefix+"other", "someone", false, "web")
	}
	kinds := []string{"agent", "owned", "other"}
	for as, sees := range map[string][]string{
		"tagged": {"agent"}, "owning": {"owned"}, "reader": nil, "by-acl": nil,
		"unscoped": kinds, "root": kinds, "": kinds, // "" is loopback
	} {
		check := func(what, name, body string, want bool) {
			t.Helper()
			if !strings.Contains(body, name) {
				t.Errorf("%q: %s of %s hides the VM itself: %s", as, what, name, body)
			}
			if strings.Contains(body, scopeSecret) != want {
				t.Errorf("%q: %s of %s shows env = %v, want %v", as, what, name, !want, want)
			}
		}
		lists := map[string]string{}
		// Nobody but the proxied list reaches GET /v1/vms by an acl rule.
		if as != "by-acl" {
			_, lists["list"] = request(t, front, as, "GET", "/v1/vms", "")
			_, lists["local list"] = request(t, front, as, "GET", "/v1/vms", "", httpapi.HeaderVia, "x")
		}
		for what, list := range lists {
			var vms []map[string]any
			if err := json.Unmarshal([]byte(list), &vms); err != nil {
				t.Fatalf("%q: %s: %v", as, what, err)
			}
			if want := map[string]int{"list": 6, "local list": 3}[what]; len(vms) != want {
				t.Errorf("%q: %s has %d VMs, want %d", as, what, len(vms), want)
			}
			for _, vm := range vms {
				name := vm["name"].(string)
				_, shown := vm["env"]
				if _, kind, _ := strings.Cut(name, "-"); shown != slices.Contains(sees, kind) {
					t.Errorf("%q: %s shows env of %s = %v", as, what, name, shown)
				}
			}
		}
		for _, kind := range kinds {
			want := slices.Contains(sees, kind)
			for _, prefix := range []string{"near-", "far-"} {
				name := prefix + kind
				code, body := request(t, front, as, "GET", "/v1/vms/"+name, "", "Accept-Encoding", "gzip")
				if code != http.StatusOK {
					t.Errorf("%q: get %s: %d %s", as, name, code, body)
				}
				check("get", name, body, want)
				if code == http.StatusOK && envShown(t, body) != want {
					t.Errorf("%q: get %s decodes env = %v, want %v", as, name, !want, want)
				}
				wantCode := http.StatusForbidden
				if want {
					wantCode = http.StatusOK
				}
				if code, _ := request(t, front, as, "GET", "/v1/vms/"+name+"/logs", ""); code != wantCode {
					t.Errorf("%q: logs of %s: %d, want %d", as, name, code, wantCode)
				}
			}
			out := mcpCall(t, front, as, "tools/call", `{"name":"vm_get","arguments":{"id":"near-`+kind+`"}}`)
			check("vm_get", "near-"+kind, out, want)
		}
		if out := mcpCall(t, front, as, "tools/call", `{"name":"vm_list","arguments":{}}`); strings.Count(out, scopeSecret) != len(sees) {
			t.Errorf("%q: vm_list shows %d environments, want %d", as, strings.Count(out, scopeSecret), len(sees))
		}
	}

	// An action admitted by an acl rule alone still works, without showing env.
	for _, name := range []string{"near-other", "far-other"} {
		code, body := request(t, front, "by-acl", "PATCH", "/v1/vms/"+name, `{"shell":"/bin/x"}`)
		if code != http.StatusOK || strings.Contains(body, scopeSecret) || !strings.Contains(body, "/bin/x") {
			t.Errorf("patch %s by acl: %d %s", name, code, body)
		}
	}
}

type fetchingForwarder struct {
	*stubForwarder
	host *scopeNode
}

func (f *fetchingForwarder) Peers() []string { return []string{"node-b"} }

func (f *fetchingForwarder) FetchPeerVMs(_ context.Context, _, query string) ([]byte, int, error) {
	resp, err := f.host.srv.Client().Get(f.host.srv.URL + "/v1/vms?" + query)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return body, resp.StatusCode, err
}

// A certificate without the agent suffix counts as a cluster peer. A rule with a
// vm_scope must limit it all the same, but not the hosts that forward requests.
func TestVMScopeOnPeerCertificates(t *testing.T) {
	t.Parallel()
	// Both hosts enforce the policy; an acl rule admits the hosts' certificates.
	policy := strings.Replace(scopePolicy, `"acls": [`,
		`"acls": [{"action": "allow", "src": ["node-a", "node-c"], "methods": ["*"], "paths": ["/v1/*"]}, `, 1)
	host := newScopeNode(t, policy, nil)
	fwd := peerAt(host)
	fwd.transport = certTransport{cn: "node-a", base: host.srv.Client().Transport}
	front := newScopeNode(t, policy, fwd)
	for prefix, n := range map[string]*scopeNode{"near-": front, "far-": host} {
		n.addVM(t, prefix+"agent", "someone", true, "agent")
		n.addVM(t, prefix+"owned", "owning", true, "web")
		n.addVM(t, prefix+"other", "someone", true, "web")
	}
	kinds := []string{"agent", "owned", "other"}
	for cert, inScope := range map[string][]string{
		"tagged": {"agent"}, "owning": {"owned"}, "tagged.agents.example.net": {"agent"},
		"unscoped": kinds, "node-c": kinds,
	} {
		for _, prefix := range []string{"near-", "far-"} {
			for _, kind := range kinds {
				vm, want := prefix+kind, http.StatusForbidden
				allowed := slices.Contains(inScope, kind)
				if allowed {
					want = http.StatusOK
				}
				if code, out := request(t, front, "", "POST", "/v1/vms/"+vm+"/exec", `{"cmd":["id"]}`, testCertHeader, cert); code != want {
					t.Errorf("%s: exec in %s: %d %s, want %d", cert, vm, code, out, want)
				}
				if code, out := request(t, front, "", "GET", "/v1/vms/"+vm+"/logs", "", testCertHeader, cert); code != want {
					t.Errorf("%s: logs of %s: %d %s, want %d", cert, vm, code, out, want)
				}
				if code, out := request(t, front, "", "GET", "/v1/vms/"+vm, "", testCertHeader, cert); code != http.StatusOK || envShown(t, out) != allowed || strings.Contains(out, scopeSecret) != allowed {
					t.Errorf("%s: get %s: %d %s, want env shown = %v", cert, vm, code, out, allowed)
				}
			}
		}
	}
}

func TestProtectedTags(t *testing.T) {
	t.Parallel()
	for _, remote := range []bool{false, true} {
		for _, tc := range []struct {
			as, vm, tags string
			want         int
		}{
			{"tagged", "agents", `["agent","more"]`, 200},
			{"tagged", "agents", `["more"]`, 403},
			{"tagged", "agents", `[]`, 403},
			{"tagged", "others", `["agent"]`, 403},
			{"owning", "mine", `["web","more"]`, 200},
			{"owning", "mine", `["web","agent"]`, 403},
			{"unscoped", "others", `["agent"]`, 200},
			{"unscoped", "agents", `[]`, 200},
			{"root", "agents", `[]`, 200},
			{"by-acl", "others", `["more"]`, 200},
			{"by-acl", "others", `["agent"]`, 403},
			{"by-acl", "agents", `["more"]`, 403},
		} {
			host := newScopeNode(t, scopePolicy, nil)
			front := host
			if remote {
				host = newScopeNode(t, "", nil)
				front = newScopeNode(t, scopePolicy, peerAt(host))
			}
			host.addVM(t, "agents", "someone", false, "agent")
			host.addVM(t, "mine", "owning", false, "web")
			host.addVM(t, "others", "someone", false, "web")
			code, body := request(t, front, tc.as, "PUT", "/v1/vms/"+tc.vm+"/tags", `{"tags":`+tc.tags+`}`)
			if code != tc.want {
				t.Errorf("remote=%v %s sets %s on %s: %d %s", remote, tc.as, tc.tags, tc.vm, code, body)
			}
		}
	}
}

func scopeArchive(t *testing.T, name string, tags ...string) []byte {
	t.Helper()
	return healthArchive(t, name, tags, nil)
}

// healthArchive is scopeArchive for a VM with this health check.
func healthArchive(t *testing.T, name string, tags []string, check *domain.HealthCheck) []byte {
	t.Helper()
	manifest, err := json.Marshal(app.ExportManifest{Version: 1, VM: app.ManifestVM{Name: name, Image: "alpine", Tags: tags, HealthCheck: check}})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw, _ := zstd.NewWriter(&out)
	tw := tar.NewWriter(zw)
	// The manifest comes first, as an export writes it.
	for _, e := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"image.tar", []byte("image")}} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data))}); err != nil {
			t.Fatal(err)
		}
		tw.Write(e.data) //nolint:errcheck
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestNewVMsMustBeInScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		as   string
		tags []string
		ok   bool
	}{
		{"tagged", []string{"agent"}, true},
		{"tagged", []string{"web"}, false},
		{"tagged", nil, false},
		{"owning", nil, true},
		{"owning", []string{"web"}, true},
		{"owning", []string{"agent"}, false}, // would put it in another identity's reach
		{"unscoped", []string{"agent"}, true},
		{"unscoped", nil, true},
		{"root", []string{"agent"}, true},
	} {
		n := newScopeNode(t, scopePolicy, nil)
		body, _ := json.Marshal(map[string]any{"name": "made", "tags": tc.tags})
		code, out := request(t, n, tc.as, "POST", "/v1/vms", string(body))
		if (code == 201) != tc.ok || (!tc.ok && code != 403) {
			t.Errorf("%s creates with %v: %d %s", tc.as, tc.tags, code, out)
		}
		code, out = request(t, n, tc.as, "POST", "/v1/vms/import?start=true", string(scopeArchive(t, "brought", tc.tags...)), "Content-Type", "application/octet-stream")
		if (code == 201) != tc.ok || (!tc.ok && code != 403) {
			t.Errorf("%s imports with %v: %d %s", tc.as, tc.tags, code, out)
		}
		args, _ := json.Marshal(map[string]any{"name": "vm_import", "arguments": map[string]string{
			"archive_base64": base64.StdEncoding.EncodeToString(scopeArchive(t, "brought-mcp", tc.tags...))}})
		if out := mcpCall(t, n, tc.as, "tools/call", string(args)); strings.Contains(out, "forbidden") == tc.ok {
			t.Errorf("%s imports by MCP with %v: %s", tc.as, tc.tags, out)
		}
		// vm_create sets no tags, so only a tag scope forbids it.
		if out := mcpCall(t, n, tc.as, "tools/call", `{"name":"vm_create","arguments":{"name":"made-mcp"}}`); strings.Contains(out, "forbidden") != (tc.as == "tagged") {
			t.Errorf("%s creates by MCP: %s", tc.as, out)
		}
		if err := n.svc.DeleteVM(context.Background(), "made-mcp"); err != nil && tc.as != "tagged" {
			t.Error(err)
		}
		vms, err := n.store.List(context.Background(), domain.VMFilter{})
		if err != nil || (len(vms) == 3) != tc.ok || (!tc.ok && len(vms) != 0) {
			t.Errorf("%s with %v left %d VMs", tc.as, tc.tags, len(vms))
		}
	}
}

// A template or network policy is shared with VMs outside the scope.
func TestScopedCallerCannotChangeSharedTemplate(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, scopePolicy, nil)
	for as, want := range map[string]int{"tagged": 403, "owning": 403, "unscoped": 200} {
		if code, body := request(t, n, as, "PUT", "/v1/templates/alpine", `{"script":"#!/bin/sh"}`); code != want && (want == 403 || code == 403) {
			t.Errorf("%s: %d %s", as, code, body)
		}
	}
}

func TestForwardingRefusedWhenVMUnreadable(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]struct {
		status      int
		contentType string
		body        string
	}{
		"error":       {500, "application/json", `{}`},
		"not json":    {200, "text/html", `<html>`},
		"no tags":     {200, "application/json", `{"id":"x1","name":"far","owner":"owning"}`},
		"no id":       {200, "application/json", `{"name":"far","owner":"owning","tags":["agent"]}`},
		"another VM":  {200, "application/json", `{"id":"x1","name":"near","owner":"owning","tags":["agent"]}`},
		"redirect":    {307, "application/json", `{}`},
		"path in id":  {200, "application/json", `{"id":"../x","name":"far","owner":"owning","tags":["agent"]}`},
		"broken json": {200, "application/json", `{"id":`},
	} {
		var acted []string
		peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || strings.HasSuffix(r.URL.Path, "/logs") {
				acted = append(acted, r.URL.Path)
			}
			w.Header().Set("Content-Type", answer.contentType)
			w.Header().Set("Location", "/v1/vms/x2")
			w.WriteHeader(answer.status)
			io.WriteString(w, answer.body) //nolint:errcheck
		}))
		front := newScopeNode(t, scopePolicy, peerAt(&scopeNode{srv: peer}))
		for _, as := range []string{"tagged", "owning"} {
			if code, body := request(t, front, as, "POST", "/v1/vms/far/start", ""); code != http.StatusBadGateway {
				t.Errorf("%s: start as %s: %d %s", name, as, code, body)
			}
			if code, body := request(t, front, as, "GET", "/v1/vms/far/logs", ""); code != http.StatusBadGateway {
				t.Errorf("%s: logs as %s: %d %s", name, as, code, body)
			}
		}
		if len(acted) != 0 {
			t.Errorf("%s: forwarded unchecked: %v", name, acted)
		}
		peer.Close()
	}
}

// The peer acts on the VM that was checked, even if its name moves on, and
// reads the tags that were checked.
func TestForwardedRequestNamesTheCheckedVM(t *testing.T) {
	t.Parallel()
	var got []string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			got = append(got, r.Method+" "+r.URL.Path+" "+string(body))
		}
		io.WriteString(w, `{"id":"x1","name":"far","owner":"someone","tags":["agent"],"env":{"TOKEN":"SECRET_ENV_VALUE_1"}}`) //nolint:errcheck
	}))
	defer peer.Close()
	front := newScopeNode(t, scopePolicy, peerAt(&scopeNode{srv: peer}))
	request(t, front, "tagged", "POST", "/v1/vms/far/snapshots/s/restore", "")
	request(t, front, "tagged", "PUT", "/v1/vms/far/tags", `{"tags":["x"], "TAGS":["agent"]}`)
	request(t, front, "unscoped", "POST", "/v1/vms/far/start", "")
	// An unscoped caller's start is checked against runs_as, so it names the
	// checked VM too.
	want := []string{"POST /v1/vms/x1/snapshots/s/restore ", `PUT /v1/vms/x1/tags {"tags":["agent"]}`, "POST /v1/vms/x1/start "}
	if !slices.Equal(got, want) {
		t.Errorf("peer got %q, want %q", got, want)
	}
}

// With acl rules alone nothing is scoped or hidden.
func TestACLOnlyPolicyUnchanged(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, `{"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/*"]}]}`, nil)
	n.addVM(t, "any", "someone", false, "web")
	if code, body := request(t, n, "reader", "GET", "/v1/vms/any", ""); code != 200 || !strings.Contains(body, scopeSecret) {
		t.Errorf("get: %d %s", code, body)
	}
	if code, _ := request(t, n, "reader", "GET", "/v1/vms/any/logs", ""); code != 200 {
		t.Errorf("logs: %d", code)
	}
	if code, body := request(t, n, "reader", "PUT", "/v1/vms/any/tags", `{"tags":["agent"]}`); code != 200 {
		t.Errorf("tags: %d %s", code, body)
	}
}

// A followed log ends once the caller may no longer read it, and events reach
// a scoped caller without fields this host does not know.
func TestScopedStreams(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, scopePolicy, nil)
	vm := n.addVM(t, "inside", "someone", true, "agent")
	asTagged := http.Header{"Authorization": {"Bearer " + auth.KeyPrefix + "tagged"}}
	resp, _ := openStream(t, n.srv.URL+"/v1/vms/inside/logs?follow=true", asTagged)
	logs := sseReader(t, resp.Body)
	if ev := nextEvent(t, logs); logLine(t, ev) != "a log line" {
		t.Fatalf("first event = %+v", ev)
	}
	if _, err := n.svc.SetTags(context.Background(), vm.ID, []string{"web"}); err != nil {
		t.Fatal(err)
	}
	if ev := nextEvent(t, logs); ev.name != "end" || ev.data != "forbidden" {
		t.Errorf("after leaving the scope: %+v", ev)
	}

	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: exited\ndata: {\"type\":\"exited\",\"vm_id\":\"x1\",\"env\":{\"TOKEN\":\"SECRET_ENV_VALUE_1\"}}\n\n") //nolint:errcheck
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer peer.Close()
	front := newScopeNode(t, scopePolicy, &fanInForwarder{
		stubForwarder: stubForwarder{selfID: "node-a", transport: peer.Client().Transport},
		peers:         map[string]string{"node-b": peer.URL},
	})
	resp, stop := openStream(t, front.srv.URL+"/v1/vms/events", asTagged)
	if ev := nextEvent(t, sseReader(t, resp.Body)); ev.name != "exited" || !strings.Contains(ev.data, "x1") || strings.Contains(ev.data, scopeSecret) {
		t.Errorf("peer event = %+v", ev)
	}
	stop()
}
