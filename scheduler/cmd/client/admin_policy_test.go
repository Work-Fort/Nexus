// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminPolicyCLI(t *testing.T) {
	var lastBody map[string]any
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		lastBody = nil
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &lastBody)
		}
		w.Header().Set("Content-Type", "application/json")
		rev := `{"revision":3,"raw_policy":"{\"nexus\": []}","sha256":"0123456789abcdef","updated_by":"kaz","comment":"c","created_at":"2026-12-19T00:00:00Z"}`
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/admin/policy", "GET /v1/admin/policy/revisions/3":
			_, _ = io.WriteString(w, rev)
		case "PUT /v1/admin/policy", "POST /v1/admin/policy/rollback":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"revision":4,"sha256":"fedcba9876543210","updated_by":"kaz"}`)
		case "GET /v1/admin/policy/revisions":
			_, _ = io.WriteString(w, `{"revisions":[{"revision":2,"sha256":"aaaaaaaaaaaaaaaa","updated_by":"ops","comment":"onboard","created_at":"2026-12-19T00:00:00Z"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	policyFile := filepath.Join(t.TempDir(), "permissions.hujson")
	if err := os.WriteFile(policyFile, []byte(`{"nexus": [/* c */]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := adminCmd(func() string { return srv.URL })
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(append([]string{"policy"}, args...))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("policy %v: %v", args, err)
		}
		return out.String()
	}

	if out := run("get", "--raw"); strings.TrimSpace(out) != `{"nexus": []}` {
		t.Fatalf("get --raw = %q", out)
	}
	if out := run("get"); !strings.Contains(out, "revision 3") || !strings.Contains(out, "updated by kaz") {
		t.Fatalf("get = %q", out)
	}
	out := run("set", policyFile, "--comment", "import", "--expected-revision", "0")
	if !strings.Contains(out, "stored revision 4") {
		t.Fatalf("set = %q", out)
	}
	if lastBody["raw_policy"] != `{"nexus": [/* c */]}` || lastBody["comment"] != "import" || lastBody["expected_revision"] != float64(0) {
		t.Fatalf("set body = %v", lastBody)
	}
	run("set", policyFile)
	if _, has := lastBody["expected_revision"]; has {
		t.Fatalf("expected_revision sent without the flag: %v", lastBody)
	}
	if out := run("history"); !strings.Contains(out, "onboard") || !strings.Contains(out, "aaaaaaaaaaaa") {
		t.Fatalf("history = %q", out)
	}
	if out := run("show", "3"); !strings.Contains(out, "revision 3") {
		t.Fatalf("show = %q", out)
	}
	run("rollback", "2", "--comment", "undo")
	if lastBody["revision"] != float64(2) || lastBody["comment"] != "undo" {
		t.Fatalf("rollback body = %v", lastBody)
	}
	want := []string{"GET /v1/admin/policy", "GET /v1/admin/policy", "PUT /v1/admin/policy", "PUT /v1/admin/policy",
		"GET /v1/admin/policy/revisions", "GET /v1/admin/policy/revisions/3", "POST /v1/admin/policy/rollback"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("requests = %v", seen)
	}
}
