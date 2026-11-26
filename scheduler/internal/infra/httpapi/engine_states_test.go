package httpapi_test

import (
	"strings"
	"testing"
)

const (
	apiEnvState = `{"description":"d","server":{"engine":"env-engine","image_tag":"v1","models_dir":"fam/var","env":{"EXAMPLE_CTX":"4096"}}}`
)

func TestEngineStateRoutes(t *testing.T) {
	srv := newTestAPI(t)
	if code, out := call(t, srv, "GET", "/v1/engine-states", ""); code != 200 || out["total"] != 0.0 {
		t.Fatalf("empty list: %d %v", code, out)
	}
	if code, _ := call(t, srv, "GET", "/v1/engine-states/none", ""); code != 404 {
		t.Errorf("unknown: %d", code)
	}
	code, out := call(t, srv, "PUT", "/v1/engine-states/env-a", apiEnvState)
	if code != 200 || out["created"] != true {
		t.Fatalf("put: %d %v", code, out)
	}
	st := out["state"].(map[string]any)
	if st["name"] != "env-a" || len(st["hash"].(string)) != 64 || st["engine_configured"] != true || st["image"] != "localhost/example-engine:v1" {
		t.Errorf("state: %v", st)
	}
	if code, _ := call(t, srv, "PUT", "/v1/engine-states/bad", `{"server":{"engine":"env-engine","image_tag":"v1","models_dir":"a","env":{"EXAMPLE_CTX":"1"}}}`); code != 422 {
		t.Errorf("a bad state: %d", code)
	}
	if code, out := call(t, srv, "PUT", "/v1/engine-states/bad", `{"server":"baseline"}`); code != 422 || out["detail"] != "invalid engine state" {
		t.Errorf("a gufo block: %d %v", code, out)
	}

	// verify: the fake machine has neither the image nor the directory
	code, out = call(t, srv, "POST", "/v1/engine-states/env-a/verify", "")
	v, _ := out["verify"].(map[string]any)
	if code != 200 || v == nil || v["ok"] == true || !strings.Contains(strings.Join(anyStrings(v["problems"]), ";"), "not on the test machine") {
		t.Fatalf("verify: %d %v", code, out)
	}
	if code, _ = call(t, srv, "POST", "/v1/engine-states/none/verify", ""); code != 404 {
		t.Errorf("verify unknown: %d", code)
	}

	code, out = call(t, srv, "POST", "/v1/engine-states/env-a/resolve", `{"env":{"EXAMPLE_CTX":"1"}}`)
	if code != 200 || len(anyStrings(out["problems"])) == 0 {
		t.Errorf("resolve with a bad override: %d %v", code, out)
	}

	// a job names the state
	code, out = call(t, srv, "POST", "/v1/jobs", `{"id":"x","owner":"research","server":{"engine_state":"nope"},"steps":[{"tool":"fake","args":["exp1"]}]}`)
	if code != 422 {
		t.Errorf("a job on an unknown state: %d %v", code, out)
	}

	if code, out = call(t, srv, "DELETE", "/v1/engine-states/env-a", ""); code != 200 || out["removed"] != "env-a" {
		t.Errorf("delete: %d %v", code, out)
	}
	if code, _ = call(t, srv, "DELETE", "/v1/engine-states/env-a", ""); code != 404 {
		t.Errorf("delete again: %d", code)
	}
}

func anyStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
