// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientSecretFiles(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		switch r.URL.Path {
		case "/v1/vms":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"vm1","name":"w","secrets":[{"name":"token","mode":256,"uid":1000,"gid":0}],"labels":{"nexus.secrets":"missing"}}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()

	vm, err := c.CreateVM(ctx, CreateVMParams{Name: "w", SecretFiles: []SecretFile{{Name: "token", Content: []byte("s3"), UID: 1000}}, SecretFilesOnRestart: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	if len(vm.Secrets) != 1 || vm.Secrets[0].Mode != 0o400 || vm.Labels["nexus.secrets"] != "missing" {
		t.Fatalf("vm = %+v", vm)
	}
	var created struct {
		SecretFiles []map[string]any `json:"secret_files"`
		OnRestart   string           `json:"secret_files_on_restart"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &created); err != nil || created.SecretFiles[0]["content_b64"] != "czM=" || created.OnRestart != "keep" {
		t.Fatalf("create body = %s", bodies[0])
	}

	if err := c.StartVMWithOptions(ctx, "vm1", StartVMOptions{SecretFiles: []SecretFile{}}); err != nil {
		t.Fatal(err)
	}
	if bodies[1] != `{"secret_files":[]}` {
		t.Fatalf("start body = %s", bodies[1])
	}
}
