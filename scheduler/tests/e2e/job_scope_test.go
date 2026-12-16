package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The daemon applies a policy file's job_scope to the holder of an API key, and not to the
// local host: the key's jobs are its own builds with the listed profile.
func TestJobScopeOfAnAPIKey(t *testing.T) {
	d := buildDaemon(t, false)
	policy := filepath.Join(d.dir, "permissions.hujson")
	must(t, os.WriteFile(policy, []byte(`{"nexus": [
		{"principals": ["worker"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["app"]}},
	]}`), 0o600))
	d.AppendConfig(fmt.Sprintf("auth:\n  policy_file: %s\n", policy))
	hold := filepath.Join(d.dir, "hold")
	must(t, os.WriteFile(hold, nil, 0o600))
	d.Start()
	code, issued := d.API("POST", "/v1/admin/keys", `{"identity":"worker","ttl":"1h"}`)
	key, _ := issued["token"].(string)
	if code != 201 || key == "" {
		t.Fatalf("no key was issued: %d", code)
	}
	as := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+d.addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}

	const build = `"build":{"profile":"app","repo":"demo","ref":"main"}`
	if code, out := d.API("POST", "/v1/jobs", `{"id":"theirs","owner":"someone",`+build+`}`); code != 201 {
		t.Fatalf("the local host's build: %d %v", code, out)
	}
	if code, out := as("POST", "/v1/jobs", `{"id":"mine",`+build+`}`); code != 201 || out["owner"] != "worker" {
		t.Fatalf("the key's build: %d %v", code, out)
	}
	for name, c := range map[string][2]string{
		"foreign owner": {"/v1/jobs", `{"owner":"someone",` + build + `}`},
		"main lane":     {"/v1/jobs", jobDoc("m", `"baseline"`, 0)},
		"foreign job":   {"/v1/jobs/theirs/cancel", ""},
		"move":          {"/v1/jobs/mine/move", `{"to":"top"}`},
	} {
		if code, out := as("POST", c[0], c[1]); code != 403 || !strings.Contains(fmt.Sprint(out["detail"]), "job_scope") {
			t.Errorf("%s: %d %v, want 403", name, code, out)
		}
	}
	if code, out := as("POST", "/v1/jobs/mine/cancel", ""); code != 200 {
		t.Errorf("cancel of its own build: %d %v", code, out)
	}
	must(t, os.Remove(hold))
	d.WaitJob("theirs", "done")
}
