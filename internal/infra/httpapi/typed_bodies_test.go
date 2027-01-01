// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/servicecalls"
)

// decodeAs registers a stub operation at a typed route, with the real
// operation's input type and the typedBodies middleware, sends body and
// returns the status and the input the handler got.
func decodeAs[I any](t *testing.T, method, path, body string) (int, I) {
	t.Helper()
	mux := http.NewServeMux()
	api := humago.New(mux, huma.DefaultConfig("test", "1"))
	api.UseMiddleware(typedBodies(api))
	var got I
	huma.Register(api, huma.Operation{OperationID: "stub", Method: method, Path: path, DefaultStatus: http.StatusNoContent},
		func(_ context.Context, in *I) (*struct{}, error) {
			got = *in
			return nil, nil
		})
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{id}", "vm1"), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Logf("%s %s %s: %d %s", method, path, body, rec.Code, rec.Body.String())
	}
	return rec.Code, got
}

// sameInput checks that every form decodes, and to the same input.
func sameInput[I any](t *testing.T, method, path string, forms ...string) I {
	t.Helper()
	var first I
	for i, body := range forms {
		code, got := decodeAs[I](t, method, path, body)
		if code != http.StatusNoContent {
			t.Fatalf("form %d %s: status %d", i, body, code)
		}
		if i == 0 {
			first = got
			continue
		}
		if !reflect.DeepEqual(first, got) {
			t.Errorf("form %d decodes differently:\n  %s\n  %+v\nwant (from %s)\n  %+v", i, body, got, forms[0], first)
		}
	}
	return first
}

// Each reader gets today's hand-written JSON, the wire form (defaults left
// out, numbers as strings) and lowerCamelCase json_name keys.
func TestTypedBodiesDecodeEveryForm(t *testing.T) {
	t.Run("create vm", func(t *testing.T) {
		in := sameInput[CreateVMInput](t, http.MethodPost, "/v1/vms",
			`{"name":"w","cores":2,"memory_mib":768,"allow_root":false,"stop_grace_sec":0,"labels":{"a":"b"},"env":{"A":"1"},`+
				`"additional_gids":[10],"secret_files":[{"name":"s","content_b64":"eA==","mode":256,"uid":0}],`+
				`"health_check":{"http":{"port":8080,"path":""},"interval_sec":5},"restart_policy":"always","remote_devices":[{"kind":"adb","serial":""}]}`,
			`{"name":"w","cores":"2","memory_mib":"768","labels":{"a":"b"},"env":{"A":"1"},"additional_gids":["10"],`+
				`"secret_files":[{"name":"s","content_b64":"eA==","mode":"256"}],"health_check":{"http":{"port":"8080"},"interval_sec":"5"},`+
				`"restart_policy":"always","remote_devices":[{"kind":"adb"}]}`,
			`{"name":"w","cores":2,"memoryMib":768,"labels":{"a":"b"},"env":{"A":"1"},"additionalGids":[10],`+
				`"secretFiles":[{"name":"s","contentB64":"eA==","mode":256}],"healthCheck":{"http":{"port":8080},"intervalSec":5},`+
				`"restartPolicy":"always","remoteDevices":[{"kind":"adb"}]}`,
		)
		b := in.Body
		if b.Name != "w" || b.Cores != 2 || b.MemoryMiB != 768 || b.HealthCheck == nil || b.HealthCheck.HTTP.Port != 8080 ||
			len(b.SecretFiles) != 1 || b.SecretFiles[0].Mode != 256 || b.AdditionalGIDs[0] != 10 || b.RestartPolicy != "always" {
			t.Errorf("decoded %+v", b)
		}
	})
	t.Run("create vm, defaults left out", func(t *testing.T) {
		// A required key the wire form leaves out reaches the handler as its default.
		in := sameInput[CreateVMInput](t, http.MethodPost, "/v1/vms",
			`{"name":"w","health_check":{"http":{"port":0},"command":[]}}`,
			`{"name":"w","health_check":{"http":{}}}`,
			`{"name":"w","healthCheck":{"http":{}}}`)
		if in.Body.RestartPolicy != "none" {
			t.Errorf("restart_policy %q: huma's default must still apply", in.Body.RestartPolicy)
		}
	})
	t.Run("start", func(t *testing.T) {
		in := sameInput[StartVMInput](t, http.MethodPost, "/v1/vms/{id}/start",
			`{"secret_files":[{"name":"s","content_b64":"eA=="}],"secret_files_on_restart":"keep"}`,
			`{"secretFiles":[{"name":"s","contentB64":"eA=="}],"secretFilesOnRestart":"keep"}`)
		if in.Body == nil || in.Body.SecretFilesOn != "keep" || len(in.Body.SecretFiles) != 1 {
			t.Errorf("decoded %+v", in.Body)
		}
		for _, empty := range []string{``, `null`} {
			if code, got := decodeAs[StartVMInput](t, http.MethodPost, "/v1/vms/{id}/start", empty); code != http.StatusNoContent || got.Body != nil {
				t.Errorf("body %q: %d %+v", empty, code, got.Body)
			}
		}
	})
	t.Run("stop", func(t *testing.T) {
		in := sameInput[StopVMInput](t, http.MethodPost, "/v1/vms/{id}/stop",
			`{"grace_sec":5,"async":true,"force":false}`, `{"grace_sec":"5","async":true}`, `{"graceSec":5,"async":true}`)
		if in.Body == nil || in.Body.GraceSec == nil || *in.Body.GraceSec != 5 || !in.Body.Async {
			t.Errorf("decoded %+v", in.Body)
		}
		// grace_sec is optional in Proto: a 0 that is sent stays sent.
		_, zero := decodeAs[StopVMInput](t, http.MethodPost, "/v1/vms/{id}/stop", `{"grace_sec":0}`)
		if zero.Body == nil || zero.Body.GraceSec == nil {
			t.Errorf("grace_sec 0 was lost: %+v", zero.Body)
		}
	})
	t.Run("exec", func(t *testing.T) {
		sameInput[ExecVMInput](t, http.MethodPost, "/v1/vms/{id}/exec", `{"cmd":["ls","-l"]}`)
		// An empty command (left out on the wire) reaches the handler, which refuses it itself.
		sameInput[ExecVMInput](t, http.MethodPost, "/v1/vms/{id}/exec", `{"cmd":[]}`, `{}`)
	})
	t.Run("image", func(t *testing.T) {
		sameInput[UpdateImageInput](t, http.MethodPut, "/v1/vms/{id}/image", `{"image":"alpine:3"}`)
		sameInput[UpdateImageInput](t, http.MethodPut, "/v1/vms/{id}/image", `{"image":""}`, `{}`)
	})
	t.Run("image, allow_root", func(t *testing.T) {
		on := sameInput[UpdateImageInput](t, http.MethodPut, "/v1/vms/{id}/image",
			`{"image":"alpine:3","allow_root":true,"allow_root_reason":"needs uid 0"}`,
			`{"image":"alpine:3","allowRoot":true,"allowRootReason":"needs uid 0"}`)
		if on.Body.AllowRoot == nil || !*on.Body.AllowRoot || on.Body.AllowRootReason != "needs uid 0" {
			t.Errorf("decoded %+v", on.Body)
		}
		// allow_root is optional in Proto: a false that is sent stays sent (it clears the opt-in).
		off := sameInput[UpdateImageInput](t, http.MethodPut, "/v1/vms/{id}/image",
			`{"image":"alpine:3","allow_root":false}`,
			`{"image":"alpine:3","allowRoot":false}`,
			`{"image":"alpine:3","allow_root":false,"allow_root_reason":""}`)
		if off.Body.AllowRoot == nil || *off.Body.AllowRoot || off.Body.AllowRootReason != "" {
			t.Errorf("allow_root false was lost: %+v", off.Body)
		}
		// Left out, it stays left out (the VM keeps its opt-in).
		kept := sameInput[UpdateImageInput](t, http.MethodPut, "/v1/vms/{id}/image",
			`{"image":"alpine:3"}`, `{"image":"alpine:3","allow_root_reason":""}`)
		if kept.Body.AllowRoot != nil {
			t.Errorf("allow_root appeared: %+v", kept.Body)
		}
		// A reason without allow_root reaches the handler, which refuses it itself.
		reason := sameInput[UpdateImageInput](t, http.MethodPut, "/v1/vms/{id}/image",
			`{"image":"alpine:3","allow_root_reason":"r"}`, `{"image":"alpine:3","allowRootReason":"r"}`)
		if reason.Body.AllowRoot != nil || reason.Body.AllowRootReason != "r" {
			t.Errorf("decoded %+v", reason.Body)
		}
	})
	t.Run("env", func(t *testing.T) {
		sameInput[PatchEnvInput](t, http.MethodPatch, "/v1/vms/{id}/env",
			`{"set":{"A":"1"},"unset":["B"]}`, `{"unset":["B"],"set":{"A":"1"}}`)
	})
	t.Run("shares", func(t *testing.T) {
		sameInput[PatchSharesInput](t, http.MethodPatch, "/v1/vms/{id}/shares",
			`{"add":["data"],"remove":[]}`, `{"add":["data"]}`)
	})
	t.Run("hold", func(t *testing.T) {
		in := sameInput[HoldVMInput](t, http.MethodPost, "/v1/vms/{id}/hold",
			`{"hold_id":"h1","reason":"r"}`, `{"holdId":"h1","reason":"r"}`)
		if in.Body == nil || in.Body.HoldID != "h1" {
			t.Errorf("decoded %+v", in.Body)
		}
		sameInput[HoldVMInput](t, http.MethodPost, "/v1/vms/{id}/interrupt", `{"hold_id":"h1"}`, `{"holdId":"h1"}`)
	})
	t.Run("release", func(t *testing.T) {
		in := sameInput[ReleaseVMInput](t, http.MethodDelete, "/v1/vms/{id}/hold",
			`{"generation":3,"force":false,"resume":true}`, `{"generation":"3","resume":true}`)
		if in.Body == nil || in.Body.Generation != 3 || !in.Body.Resume {
			t.Errorf("decoded %+v", in.Body)
		}
	})
	t.Run("create drive", func(t *testing.T) {
		sameInput[CreateDriveInput](t, http.MethodPost, "/v1/drives",
			`{"name":"d","size":"1G","mount_path":"","tags":[]}`, `{"name":"d","size":"1G"}`)
		sameInput[CreateDriveInput](t, http.MethodPost, "/v1/drives",
			`{"owner":"o","name":"d","size":"1G","mount_path":"/data"}`, `{"owner":"o","name":"d","size":"1G","mountPath":"/data"}`)
	})
	t.Run("clone drive", func(t *testing.T) {
		sameInput[CloneDriveInput](t, http.MethodPost, "/v1/drives/clone",
			`{"source_volume_ref":"a","name":"b","allow_live":true,"tags":["x"]}`,
			`{"sourceVolumeRef":"a","name":"b","allowLive":true,"tags":["x"]}`)
	})
	t.Run("attach drive", func(t *testing.T) {
		sameInput[AttachDriveInput](t, http.MethodPost, "/v1/drives/{id}/attach",
			`{"vm_id":"v","read_only":false}`, `{"vm_id":"v"}`, `{"vmId":"v"}`)
		sameInput[AttachDriveInput](t, http.MethodPost, "/v1/drives/{id}/attach",
			`{"vm_id":"v","read_only":true}`, `{"vmId":"v","readOnly":true}`)
	})
}

func TestTypedBodiesUnknownAndInvalid(t *testing.T) {
	// A key neither Proto nor the handler knows is ignored, as a generated reader does.
	sameInput[CreateDriveInput](t, http.MethodPost, "/v1/drives",
		`{"name":"d","size":"1G","mount_path":"/m"}`, `{"name":"d","size":"1G","mount_path":"/m","added_later":{"x":1}}`)
	// A body the generated type refuses reaches the handler unchanged and is refused as before.
	if code, _ := decodeAs[CreateDriveInput](t, http.MethodPost, "/v1/drives", `{"name":5,"size":"1G","mount_path":"/m"}`); code != http.StatusUnprocessableEntity {
		t.Errorf("wrong type: status %d, want 422", code)
	}
	if code, _ := decodeAs[CreateDriveInput](t, http.MethodPost, "/v1/drives", `[1]`); code == http.StatusNoContent {
		t.Errorf("array body accepted")
	}
}

// schedulerRequests are typed request routes the scheduler API serves; its
// own tests check them (scheduler/internal/infra/httpapi).
var schedulerRequests = map[string]bool{
	// isolated placement v2 (scheduler/internal/infra/httpapi/cluster_isolated.go)
	"POST /v1/cluster/placements/v2/isolated":                  true,
	"POST /v1/cluster/placements/v2/isolated/resolve-or-fence": true,
	"POST /v1/cluster/placements/v2/isolated/cancel":           true,
	"GET /v1/cluster/placements/v2/isolated/capabilities":      true,
	"POST /v1/jobs": true,
	// delegated job reads (scheduler/internal/infra/httpapi/delegated_read.go; the bodies are
	// decoded with the generated types, delegated_read_test.go runs Proto's vectors)
	"POST /v1/delegated/jobs/{id}/read":     true,
	"POST /v1/delegated/jobs/{id}/log":      true,
	"POST /v1/delegated/jobs/{id}/artifact": true,
	// shared policy API (scheduler/internal/infra/httpapi/shared_policy.go)
	"PUT /v1/policy/shared":           true,
	"POST /v1/policy/shared/validate": true,
	"POST /v1/policy/shared/eval":     true,
	"POST /v1/policy/shared/rollback": true,
}

// muxRequests are typed request routes served on the plain mux, whose
// handlers decode the generated type themselves (remote_devices.go).
var muxRequests = map[string]bool{
	"POST /v1/remote-devices/{id}/lease":  true,
	"PATCH /v1/remote-devices/{id}/lease": true,
	// session grants (remote_device_session_grants.go)
	"PUT /v1/remote-devices/{id}/session-grants":             true,
	"POST /v1/peer/remote-devices/{id}/session-grants/query": true,
	"PUT /v1/peer/remote-devices/{id}/session-grants":        true,
	// peer-only routes (remote_device_peer.go)
	"POST /v1/peer/remote-devices/query":        true,
	"POST /v1/peer/remote-devices/{id}/lease":   true,
	"POST /v1/peer/remote-devices/{id}/attach":  true,
	"PATCH /v1/peer/remote-devices/{id}/lease":  true,
	"DELETE /v1/peer/remote-devices/{id}/lease": true,
	// cross-node lease bridges (remote_device_bridge.go)
	"POST /v1/peer/remote-devices/resolve-vm":                true,
	"POST /v1/peer/remote-devices/bridges":                   true,
	"PATCH /v1/peer/remote-devices/bridges/{lease_id}":       true,
	"DELETE /v1/peer/remote-devices/bridges/{lease_id}":      true,
	"POST /v1/peer/remote-devices/leases/{lease_id}/confirm": true,
	"DELETE /v1/peer/remote-devices/leases/{lease_id}":       true,
	// leader ownership routes (remote_device_ownership.go)
	"POST /v1/peer/remote-devices/ownership/claim":            true,
	"POST /v1/peer/remote-devices/ownership/renew":            true,
	"POST /v1/peer/remote-devices/ownership/release":          true,
	"POST /v1/peer/remote-devices/ownership/lease-projection": true,
	"POST /v1/peer/remote-devices/ownership/coverage":         true,
}

// pendingRequestFields are Proto request fields that a newer Proto release
// added before their handler support landed. Keep it short: each entry names
// the change that reads it, and goes once that change is in.
var pendingRequestFields = map[string]bool{}

// Every field of each typed request is a key its handler reads, so no field a
// caller sends is lost, and every typed request route is a huma operation
// (the middleware only sees those).
func TestTypedRequestsMatchHandlerSchemas(t *testing.T) {
	api := registerRoutes(http.NewServeMux(), &app.VMService{}, app.NewHealthService())
	doc := api.OpenAPI()
	reg := doc.Components.Schemas
	for key, route := range servicecalls.Typed {
		if route.Request == "" || schedulerRequests[key] || muxRequests[key] {
			continue
		}
		method, path, _ := strings.Cut(key, " ")
		item := doc.Paths[path]
		if item == nil {
			t.Errorf("%s: not a huma operation of the VM API", key)
			continue
		}
		op := map[string]*huma.Operation{"POST": item.Post, "PUT": item.Put, "PATCH": item.Patch, "DELETE": item.Delete}[method]
		if op == nil || requestSchema(op) == nil {
			t.Errorf("%s: no request body schema", key)
			continue
		}
		schema := resolveSchema(requestSchema(op), reg)
		mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(route.Request))
		if err != nil {
			t.Fatal(err)
		}
		fields := mt.Descriptor().Fields()
		for i := 0; i < fields.Len(); i++ {
			if name := string(fields.Get(i).Name()); schema.Properties[name] == nil && !pendingRequestFields[route.Request+"."+name] {
				t.Errorf("%s: %s.%s is not read by the handler", key, route.Request, name)
			}
		}
	}
}
