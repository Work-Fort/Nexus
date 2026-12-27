// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

func newKeyedHandler(t *testing.T) (http.Handler, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nexus.db")
	store, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, newHandlerFakeStorage()), app.WithDriveSnapshotStore(store),
		app.WithKeyedStore(store), app.WithSecretFS(&memSecretFS{files: map[string][]domain.SecretFile{}}))
	health := app.NewHealthService()
	health.Start(context.Background())
	return httpapi.NewHandler(svc, health), path
}

// keyedDo sends a raw JSON body as caller (empty: no principal).
func keyedDo(h http.Handler, caller, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if caller != "" {
		req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Subject: caller, AuthMethod: "oidc"}))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func provisioningCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("not a ProvisioningError: %s", rec.Body)
	}
	return e.Code
}

type keyedDriveResp struct {
	Drive struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"drive"`
	Revision string `json:"revision"`
}

type keyedVMResp struct {
	VM struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vm"`
	Revision string `json:"revision"`
}

func mustCreated[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func expectCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body)
	}
	if got := provisioningCode(t, rec); got != "PROVISIONING_ERROR_CODE_"+code {
		t.Fatalf("code %s, want %s", got, code)
	}
}

const driveBody = `{"idempotency_key":"k-1","name":"state","size":"1Mi","mount_path":"/state"}`

func TestKeyedDriveReplayConflictAndNameTaken(t *testing.T) {
	h, _ := newKeyedHandler(t)
	first := mustCreated[keyedDriveResp](t, keyedDo(h, "alice", "POST", "/v1/keyed/drives", driveBody))
	if first.Revision != "1" || first.Drive.ID == "" {
		t.Fatalf("first = %+v", first)
	}
	// The answer was lost: the replay returns the same drive and revision.
	again := mustCreated[keyedDriveResp](t, keyedDo(h, "alice", "POST", "/v1/keyed/drives", driveBody))
	if again != first {
		t.Fatalf("replay = %+v, want %+v", again, first)
	}
	// Same key, other request.
	expectCode(t, keyedDo(h, "alice", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-1","name":"state","size":"2Mi","mount_path":"/state"}`), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	// Another key for a name that is taken: never an adoption.
	expectCode(t, keyedDo(h, "alice", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-2","name":"state","size":"1Mi","mount_path":"/state"}`), http.StatusConflict, "RESOURCE_NAME_TAKEN")
	// The failed name doesn't burn k-2.
	mustCreated[keyedDriveResp](t, keyedDo(h, "alice", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-2","name":"other","size":"1Mi","mount_path":"/state"}`))
	// Another caller's identical key and request is a separate replay key,
	// so it can't read alice's result: its own create finds the name taken.
	expectCode(t, keyedDo(h, "bob", "POST", "/v1/keyed/drives", driveBody), http.StatusConflict, "RESOURCE_NAME_TAKEN")
	// Exactly one drive named state.
	rec := doRequest(h, "GET", "/v1/drives", nil)
	if n := strings.Count(rec.Body.String(), `"name":"state"`); n != 1 {
		t.Fatalf("drives named state: %d (%s)", n, rec.Body)
	}
}

func TestKeyedRequiresKeyAndLegacyRefusesIt(t *testing.T) {
	h, _ := newKeyedHandler(t)
	if rec := keyedDo(h, "", "POST", "/v1/keyed/drives", `{"name":"a","size":"1Mi","mount_path":"/a"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("keyed without key: %d %s", rec.Code, rec.Body)
	}
	if rec := keyedDo(h, "", "POST", "/v1/drives", driveBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("legacy drive with key: %d %s", rec.Code, rec.Body)
	}
	if rec := keyedDo(h, "", "POST", "/v1/vms", `{"idempotency_key":"k","name":"vm","image":"alpine"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("legacy VM with key: %d %s", rec.Code, rec.Body)
	}
	if rec := keyedDo(h, "", "GET", "/v1/drives", ""); !strings.Contains(rec.Body.String(), "[]") && rec.Body.String() != "null\n" {
		t.Fatalf("a refused create left a drive: %s", rec.Body)
	}
}

func TestKeyedOutcomeUnknown(t *testing.T) {
	h, path := newKeyedHandler(t)
	rec := keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody)
	d := mustCreated[keyedDriveResp](t, rec)
	// Turn the record back into a pending reservation, as a crash between
	// reserve and complete leaves it.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE keyed_records SET status = 'pending', resource_id = '' WHERE idem_key = 'k-1'`); err != nil {
		t.Fatal(err)
	}
	expectCode(t, keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody), http.StatusConflict, "OUTCOME_UNKNOWN")
	if rec := doRequest(h, "GET", "/v1/drives/"+d.Drive.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("drive gone: %d", rec.Code)
	}
}

func TestKeyedVMSecretFilesExcluded(t *testing.T) {
	h, _ := newKeyedHandler(t)
	body := func(secret string) string {
		return `{"idempotency_key":"k-vm","name":"web","image":"alpine","secret_files":[{"name":"token","content_b64":"` + secret + `"}]}`
	}
	first := keyedDo(h, "", "POST", "/v1/keyed/vms", body("c2VjcmV0LTE="))
	vm := mustCreated[keyedVMResp](t, first)
	if strings.Contains(first.Body.String(), "c2VjcmV0") {
		t.Fatalf("answer carries the secret: %s", first.Body)
	}
	again := mustCreated[keyedVMResp](t, keyedDo(h, "", "POST", "/v1/keyed/vms", body("b3RoZXI=")))
	if again != vm || again.Revision != "1" {
		t.Fatalf("replay with other secret content = %+v, want %+v", again, vm)
	}
	expectCode(t, keyedDo(h, "", "POST", "/v1/keyed/vms",
		`{"idempotency_key":"k-vm","name":"web","image":"busybox"}`), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
}

func condDelete(h http.Handler, kind, id, key, rev string) *httptest.ResponseRecorder {
	field := map[string]string{"drives": "drive_id", "vms": "vm_id"}[kind]
	return keyedDo(h, "", "POST", "/v1/keyed/"+kind+"/"+id+"/conditional-delete",
		`{"idempotency_key":"k-clean","`+field+`":"`+id+`","expected_idempotency_key":"`+key+`","expected_revision":"`+rev+`"}`)
}

func TestKeyedConditionalDeleteDrive(t *testing.T) {
	h, _ := newKeyedHandler(t)
	d := mustCreated[keyedDriveResp](t, keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody))
	// Wrong key, wrong revision: kept.
	expectCode(t, condDelete(h, "drives", d.Drive.ID, "k-other", "1"), http.StatusConflict, "RESOURCE_CHANGED")
	expectCode(t, condDelete(h, "drives", d.Drive.ID, "k-1", "2"), http.StatusConflict, "RESOURCE_CHANGED")
	// By name, never: no drive has that ID.
	if rec := condDelete(h, "drives", "state", "k-1", "1"); rec.Code != http.StatusNotFound {
		t.Fatalf("cleanup by name: %d %s", rec.Code, rec.Body)
	}
	rec := condDelete(h, "drives", d.Drive.ID, "k-1", "1")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "already_removed") {
		t.Fatalf("cleanup: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "GET", "/v1/drives/"+d.Drive.ID, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("drive kept: %d", rec.Code)
	}
	rec = condDelete(h, "drives", d.Drive.ID, "k-1", "1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"already_removed":true`) {
		t.Fatalf("replayed cleanup: %d %s", rec.Code, rec.Body)
	}
	// The create key now names a removed drive: never recreated.
	expectCode(t, keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody), http.StatusConflict, "RESOURCE_CHANGED")
}

func TestKeyedConditionalDeleteRefusesUsedDrive(t *testing.T) {
	for _, tc := range []struct {
		name string
		use  func(t *testing.T, h http.Handler, id string)
		code string
	}{
		{"attached then detached", func(t *testing.T, h http.Handler, id string) {
			mustCreated[keyedVMResp](t, keyedDo(h, "", "POST", "/v1/keyed/vms", `{"idempotency_key":"k-vm","name":"web","image":"alpine"}`))
			if rec := doRequest(h, "POST", "/v1/drives/"+id+"/attach", map[string]any{"vm_id": "web"}); rec.Code >= 300 {
				t.Fatalf("attach: %d %s", rec.Code, rec.Body)
			}
			if rec := doRequest(h, "POST", "/v1/drives/"+id+"/detach?vm_id=web", nil); rec.Code >= 300 {
				t.Fatalf("detach: %d %s", rec.Code, rec.Body)
			}
		}, "RESOURCE_IN_USE"},
		{"snapshotted", func(t *testing.T, h http.Handler, id string) {
			if rec := doRequest(h, "POST", "/v1/drive-snapshots", map[string]any{"drive": id, "name": "s"}); rec.Code != http.StatusCreated {
				t.Fatalf("snapshot: %d %s", rec.Code, rec.Body)
			}
		}, "RESOURCE_IN_USE"},
		{"cloned", func(t *testing.T, h http.Handler, id string) {
			if rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{"source_volume_ref": id, "name": "copy"}); rec.Code >= 300 {
				t.Fatalf("clone: %d %s", rec.Code, rec.Body)
			}
		}, "RESOURCE_IN_USE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newKeyedHandler(t)
			d := mustCreated[keyedDriveResp](t, keyedDo(h, "", "POST", "/v1/keyed/drives", driveBody))
			tc.use(t, h, d.Drive.ID)
			expectCode(t, condDelete(h, "drives", d.Drive.ID, "k-1", "1"), http.StatusConflict, tc.code)
			if rec := doRequest(h, "GET", "/v1/drives/"+d.Drive.ID, nil); rec.Code != http.StatusOK {
				t.Fatalf("drive removed: %d", rec.Code)
			}
		})
	}
}

func TestKeyedConditionalDeleteVM(t *testing.T) {
	const vmBody = `{"idempotency_key":"k-vm","name":"web","image":"alpine"}`
	t.Run("unused", func(t *testing.T) {
		h, _ := newKeyedHandler(t)
		vm := mustCreated[keyedVMResp](t, keyedDo(h, "", "POST", "/v1/keyed/vms", vmBody))
		if rec := condDelete(h, "vms", vm.VM.ID, "k-vm", vm.Revision); rec.Code != http.StatusOK {
			t.Fatalf("cleanup: %d %s", rec.Code, rec.Body)
		}
		if rec := doRequest(h, "GET", "/v1/vms/"+vm.VM.ID, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("VM kept: %d", rec.Code)
		}
	})
	t.Run("started", func(t *testing.T) {
		h, _ := newKeyedHandler(t)
		vm := mustCreated[keyedVMResp](t, keyedDo(h, "", "POST", "/v1/keyed/vms", vmBody))
		if rec := doRequest(h, "POST", "/v1/vms/"+vm.VM.ID+"/start", nil); rec.Code >= 300 {
			t.Fatalf("start: %d %s", rec.Code, rec.Body)
		}
		if rec := doRequest(h, "POST", "/v1/vms/"+vm.VM.ID+"/stop", nil); rec.Code >= 300 {
			t.Fatalf("stop: %d %s", rec.Code, rec.Body)
		}
		expectCode(t, condDelete(h, "vms", vm.VM.ID, "k-vm", vm.Revision), http.StatusConflict, "RESOURCE_IN_USE")
	})
	t.Run("edited", func(t *testing.T) {
		h, _ := newKeyedHandler(t)
		vm := mustCreated[keyedVMResp](t, keyedDo(h, "", "POST", "/v1/keyed/vms", vmBody))
		if rec := doRequest(h, "PUT", "/v1/vms/"+vm.VM.ID+"/tags", map[string]any{"tags": []string{"x"}}); rec.Code >= 300 {
			t.Fatalf("tags: %d %s", rec.Code, rec.Body)
		}
		expectCode(t, condDelete(h, "vms", vm.VM.ID, "k-vm", vm.Revision), http.StatusConflict, "RESOURCE_CHANGED")
	})
}

// TestKeyedContractVectors runs the steps of Work-Fort/Proto's provisioning
// contract vectors that call Nexus's keyed routes.
func TestKeyedContractVectors(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Fatalf("Proto module not found: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "contract-tests", "project_provisioning.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			ID    string `json:"id"`
			Steps []struct {
				Kind    string          `json:"kind"`
				Route   string          `json:"route"`
				Request json.RawMessage `json:"request"`
				Expect  struct {
					HTTPStatus int `json:"http_status"`
					Response   struct {
						Code string `json:"code"`
					} `json:"response"`
				} `json:"expect"`
			} `json:"steps"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, v := range file.Vectors {
		for _, st := range v.Steps {
			if st.Kind != "call" || !strings.HasPrefix(st.Route, "POST /v1/keyed/") {
				continue
			}
			ran++
			t.Run(v.ID, func(t *testing.T) {
				switch v.ID {
				case "cleanup-concurrent-use":
					// Given: the vector's key created the drive, with
					// revision 1. A VM attaches it first.
					var req struct {
						ExpectedKey string `json:"expected_idempotency_key"`
					}
					_ = json.Unmarshal(st.Request, &req)
					h, _ := newKeyedHandler(t)
					d := mustCreated[keyedDriveResp](t, keyedDo(h, "service-hive", "POST", "/v1/keyed/drives",
						`{"idempotency_key":"`+req.ExpectedKey+`","name":"drv","size":"1Mi","mount_path":"/d"}`))
					mustCreated[keyedVMResp](t, keyedDo(h, "", "POST", "/v1/keyed/vms", `{"idempotency_key":"k-vm","name":"web","image":"alpine"}`))
					if rec := doRequest(h, "POST", "/v1/drives/"+d.Drive.ID+"/attach", map[string]any{"vm_id": "web"}); rec.Code >= 300 {
						t.Fatalf("attach: %d %s", rec.Code, rec.Body)
					}
					// The vector's request, with drv-1 standing for the ID.
					body := strings.ReplaceAll(string(st.Request), "drv-1", d.Drive.ID)
					rec := keyedDo(h, "service-hive", "POST", "/v1/keyed/drives/"+d.Drive.ID+"/conditional-delete", body)
					if rec.Code != st.Expect.HTTPStatus || provisioningCode(t, rec) != st.Expect.Response.Code {
						t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, st.Expect.HTTPStatus, st.Expect.Response.Code)
					}
					if rec := doRequest(h, "GET", "/v1/drives/"+d.Drive.ID, nil); rec.Code != http.StatusOK {
						t.Fatalf("drive removed: %d", rec.Code)
					}
				default:
					t.Fatalf("vector %s calls %s and has no runner here", v.ID, st.Route)
				}
			})
		}
	}
	if ran == 0 {
		t.Fatal("no vector calls a keyed route")
	}
}
