// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

func wireBody(t *testing.T, m proto.Message) string {
	t.Helper()
	b, err := wire.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wireOK(t *testing.T, rec *httptest.ResponseRecorder, status int, m proto.Message) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body)
	}
	if err := wire.Unmarshal(rec.Body.Bytes(), m); err != nil {
		t.Fatalf("response is not %T: %v: %s", m, err, rec.Body)
	}
}

// TestKeyedProtoJSONWire posts the ProtoJSON of the Proto request messages
// (int64 revisions as JSON strings) and reads the answers as the Proto
// response messages.
func TestKeyedProtoJSONWire(t *testing.T) {
	h, _ := newKeyedHandler(t)

	var cd nexusv1.CreateDriveResponse
	wireOK(t, keyedDo(h, "", "POST", "/v1/keyed/drives", wireBody(t, &nexusv1.CreateDriveRequest{
		IdempotencyKey: "k-d", Name: "data", Size: "1Mi", MountPath: "/data",
	})), http.StatusCreated, &cd)
	if cd.GetDrive().GetId() == "" || cd.GetRevision() != 1 {
		t.Fatalf("create drive: %v", &cd)
	}

	var cv nexusv1.CreateVmResponse
	wireOK(t, keyedDo(h, "", "POST", "/v1/keyed/vms", wireBody(t, &nexusv1.CreateVmRequest{
		IdempotencyKey: "k-v", Name: "web", Image: "alpine",
	})), http.StatusCreated, &cv)
	if cv.GetVm().GetId() == "" || cv.GetRevision() != 1 {
		t.Fatalf("create vm: %v", &cv)
	}

	delDrive := wireBody(t, &nexusv1.ConditionalDeleteDriveRequest{
		IdempotencyKey: "c-d", DriveId: cd.GetDrive().GetId(), ExpectedIdempotencyKey: "k-d", ExpectedRevision: cd.GetRevision(),
	})
	var raw map[string]any
	if err := json.Unmarshal([]byte(delDrive), &raw); err != nil || raw["expected_revision"] != "1" {
		t.Fatalf("ProtoJSON should carry expected_revision as a string: %s", delDrive)
	}
	var dd nexusv1.ConditionalDeleteDriveResponse
	wireOK(t, keyedDo(h, "", "POST", "/v1/keyed/drives/"+cd.GetDrive().GetId()+"/conditional-delete", delDrive), http.StatusOK, &dd)
	if dd.GetDriveId() != cd.GetDrive().GetId() || dd.GetAlreadyRemoved() {
		t.Fatalf("delete drive: %v", &dd)
	}

	var dv nexusv1.ConditionalDeleteVmResponse
	wireOK(t, keyedDo(h, "", "POST", "/v1/keyed/vms/"+cv.GetVm().GetId()+"/conditional-delete", wireBody(t, &nexusv1.ConditionalDeleteVmRequest{
		IdempotencyKey: "c-v", VmId: cv.GetVm().GetId(), ExpectedIdempotencyKey: "k-v", ExpectedRevision: cv.GetRevision(),
	})), http.StatusOK, &dv)
	if dv.GetVmId() != cv.GetVm().GetId() {
		t.Fatalf("delete vm: %v", &dv)
	}
}

func TestKeyedExpectedRevisionAsNumber(t *testing.T) {
	h, _ := newKeyedHandler(t)
	d := mustCreated[keyedDriveResp](t, keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody))
	rec := keyedDo(h, "", "POST", "/v1/keyed/drives/"+d.Drive.ID+"/conditional-delete",
		`{"idempotency_key":"c-1","expected_idempotency_key":"k-1","expected_revision":1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("numeric expected_revision: %d %s", rec.Code, rec.Body)
	}
	rec = keyedDo(h, "", "POST", "/v1/keyed/drives/"+d.Drive.ID+"/conditional-delete",
		`{"idempotency_key":"c-2","expected_idempotency_key":"k-1","expected_revision":"x"}`)
	if rec.Code < 400 || rec.Code >= 500 {
		t.Fatalf("bad expected_revision: %d %s", rec.Code, rec.Body)
	}
}

// TestKeyedCleanupKey: the cleanup's own key replays with the same inputs and
// conflicts with other ones.
func TestKeyedCleanupKey(t *testing.T) {
	h, _ := newKeyedHandler(t)
	d := mustCreated[keyedDriveResp](t, keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody))
	other := mustCreated[keyedDriveResp](t, keyedDo(h, "", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-2","name":"other","size":"1Mi","mount_path":"/other"}`))
	del := func(id, cleanKey, key, rev string) *httptest.ResponseRecorder {
		return keyedDo(h, "", "POST", "/v1/keyed/drives/"+id+"/conditional-delete",
			`{"idempotency_key":"`+cleanKey+`","expected_idempotency_key":"`+key+`","expected_revision":"`+rev+`"}`)
	}
	if rec := del(d.Drive.ID, "c-1", "k-1", "1"); rec.Code != http.StatusOK {
		t.Fatalf("cleanup: %d %s", rec.Code, rec.Body)
	}
	if rec := del(d.Drive.ID, "c-1", "k-1", "1"); rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) ||
		!contains(rec.Body.String(), `"already_removed":true`) {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body)
	}
	// Same cleanup key, other resource / expected key / revision.
	expectCode(t, del(other.Drive.ID, "c-1", "k-2", "1"), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	expectCode(t, del(d.Drive.ID, "c-1", "k-x", "1"), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	expectCode(t, del(d.Drive.ID, "c-1", "k-1", "2"), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	// A new cleanup key on the removed drive with another revision: changed.
	expectCode(t, del(d.Drive.ID, "c-2", "k-1", "2"), http.StatusConflict, "RESOURCE_CHANGED")
	// The other drive is untouched.
	if rec := doRequest(h, "GET", "/v1/drives/"+other.Drive.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("other drive: %d", rec.Code)
	}
	// A refused cleanup frees its key.
	expectCode(t, del(other.Drive.ID, "c-3", "k-2", "5"), http.StatusConflict, "RESOURCE_CHANGED")
	if rec := del(other.Drive.ID, "c-3", "k-2", "1"); rec.Code != http.StatusOK {
		t.Fatalf("cleanup after refusal: %d %s", rec.Code, rec.Body)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestKeyedReplayOwnerAndReauthorization: an empty owner and the caller's
// own name are one replay key, and a replay is refused once the caller lost
// the right to create.
func TestKeyedReplayOwnerAndReauthorization(t *testing.T) {
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, newHandlerFakeStorage()), app.WithKeyedStore(store),
		app.WithSecretFS(&memSecretFS{files: map[string][]domain.SecretFile{}}))
	var policy atomic.Pointer[auth.PolicyEngine]
	setPolicy := func(doc string) {
		pe, err := auth.ParsePolicy([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		policy.Store(pe)
	}
	setPolicy(`{"nexus": [{"principals": ["alice"], "capabilities": ["drive:create", "vm:launch"]}]}`)
	svc.SetPolicyProvider(auth.AppPolicyProvider(policy.Load))
	health := app.NewHealthService()
	health.Start(context.Background())
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	first := mustCreated[keyedDriveResp](t, keyedDo(h, "alice", "POST", "/v1/keyed/drives", driveBody))
	named := keyedDo(h, "alice", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-1","owner":"alice","name":"state","size":"1Mi","mount_path":"/state"}`)
	if got := mustCreated[keyedDriveResp](t, named); got.Drive.ID != first.Drive.ID {
		t.Fatalf("owner \"alice\" replay made %s, want %s", got.Drive.ID, first.Drive.ID)
	}
	// Naming another owner is refused before any key is used.
	expectCode(t, keyedDo(h, "alice", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-9","owner":"bob","name":"x","size":"1Mi","mount_path":"/x"}`), http.StatusForbidden, "DELEGATION_DENIED")

	vm := mustCreated[keyedVMResp](t, keyedDo(h, "alice", "POST", "/v1/keyed/vms", `{"idempotency_key":"k-vm","name":"web","image":"alpine"}`))
	if vm.VM.ID == "" {
		t.Fatal("no VM")
	}

	// vm_scope narrowed so alice's own resources fall outside it (the route
	// capability itself is checked per request by the auth middleware):
	// replays are refused.
	setPolicy(`{"nexus": [{"principals": ["alice"], "capabilities": ["drive:create", "vm:launch"], "vm_scope": {"tags": ["agent"]}}]}`)
	expectCode(t, keyedDo(h, "alice", "POST", "/v1/keyed/drives", driveBody), http.StatusForbidden, "DELEGATION_DENIED")
	expectCode(t, keyedDo(h, "alice", "POST", "/v1/keyed/vms", `{"idempotency_key":"k-vm","name":"web","image":"alpine"}`),
		http.StatusForbidden, "DELEGATION_DENIED")
}

// TestKeyedVMConditionalDeleteForwarded: conditional cleanup of a VM on
// another node is forwarded to that node.
func TestKeyedVMConditionalDeleteForwarded(t *testing.T) {
	var gotPath, gotBy string
	remote := http.NewServeMux()
	remote.HandleFunc("POST /v1/keyed/vms/{id}/conditional-delete", func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotBy = r.URL.Path, r.Header.Get(httpapi.HeaderForwardedBy)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vm_id":"` + r.PathValue("id") + `"}`))
	})
	srv := httptest.NewServer(remote)
	t.Cleanup(srv.Close)

	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	fwd := &stubForwarder{selfID: "node-a", transport: srv.Client().Transport,
		resolveFn: func(_ context.Context, ref string) (string, error) {
			if ref == "remote-vm" {
				return srv.URL, nil
			}
			return "", nil
		}}
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, svc, health, fwd)

	rec := keyedDo(mux, "", "POST", "/v1/keyed/vms/remote-vm/conditional-delete",
		`{"idempotency_key":"c","expected_idempotency_key":"k","expected_revision":"1"}`)
	if rec.Code != http.StatusOK || gotPath != "/v1/keyed/vms/remote-vm/conditional-delete" || gotBy != "node-a" {
		t.Fatalf("not forwarded: %d %s path=%q by=%q", rec.Code, rec.Body, gotPath, gotBy)
	}
	if rec.Header().Get(httpapi.HeaderForwardedTo) != srv.URL {
		t.Fatalf("forwarded-to header: %q", rec.Header().Get(httpapi.HeaderForwardedTo))
	}
	// Keyed creates are never forwarded.
	gotPath = ""
	_ = keyedDo(mux, "", "POST", "/v1/keyed/vms", `{"idempotency_key":"k","name":"x"}`)
	if gotPath != "" {
		t.Fatalf("keyed create forwarded to %q", gotPath)
	}
}
