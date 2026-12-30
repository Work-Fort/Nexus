// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestHealthCheckAPI(t *testing.T) {
	handler, svc, store := setupHandlerWithStorage(t)
	send := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := doRequest(handler, method, path, json.RawMessage(body))
		if rec.Code != want {
			t.Fatalf("%s %s %s = %d %s, want %d", method, path, body, rec.Code, rec.Body, want)
		}
		var v map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return v
	}
	plain := send("POST", "/v1/vms", `{"name":"plain"}`, http.StatusCreated)
	for _, f := range []string{"health_check", "health", "restart_max_tries", "restart_tries", "restart_gave_up"} {
		if _, ok := plain[f]; ok {
			t.Errorf("a VM without a check shows %s", f)
		}
	}
	vm := send("POST", "/v1/vms", `{"name":"web","restart_policy":"always","restart_max_tries":4,"health_check":{"http":{"port":8080,"path":"/livez"}}}`, http.StatusCreated)
	if c := vm["health_check"].(map[string]any); c["interval_sec"] != 30.0 || vm["restart_max_tries"] != 4.0 {
		t.Fatalf("created = %v", vm)
	}

	const url = "/v1/vms/web/health-check"
	for _, body := range []string{
		`{}`, `{"http":{"port":0}}`, `{"http":{"port":1},"command":["true"]}`,
		`{"disabled":true,"http":{"port":1}}`, `{"http":{"port":1},"interval_sec":-1}`,
	} {
		send("PUT", url, body, http.StatusBadRequest)
	}
	send("PUT", url, `{"http":{"port":1},"intervall_sec":9}`, http.StatusUnprocessableEntity)
	send("PUT", "/v1/vms/none/health-check", `{"http":{"port":1}}`, http.StatusNotFound)
	vm = send("PUT", url, `{"command":["probe"],"failure_exit_codes":[2],"max_restarts":1}`, http.StatusOK)
	if c := vm["health_check"].(map[string]any); c["http"] != nil || c["max_restarts"] != 1.0 {
		t.Fatalf("replaced = %v", c)
	}

	ctx, id := context.Background(), vm["id"].(string)
	if err := svc.StartVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := store.SetHealthStatus(ctx, id, domain.HealthStatus{State: domain.HealthStateUnhealthy, Restarts: 1, GaveUp: true,
		LastFailure: "exit code 2", LastFailureAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	h := send("GET", "/v1/vms/web", "", http.StatusOK)["health"].(map[string]any)
	if h["state"] != "unhealthy" || h["restarts"] != 1.0 || h["gave_up"] != true || h["last_failure"] != "exit code 2" ||
		!strings.HasPrefix(h["last_failure_at"].(string), "2026-01-02T03:04:05") {
		t.Fatalf("health = %v", h)
	}

	if vm = send("PUT", url, `{"disabled":true}`, http.StatusOK); vm["health_check"] != nil || vm["health"] != nil {
		t.Fatalf("after removal = %v", vm)
	}
	const policy = "/v1/vms/web/restart-policy"
	if vm = send("PUT", policy, `{"restart_policy":"always","restart_strategy":"fixed"}`, http.StatusOK); vm["restart_max_tries"] != 4.0 {
		t.Fatalf("an omitted limit was changed: %v", vm)
	}
	if vm = send("PUT", policy, `{"restart_policy":"always","restart_strategy":"fixed","restart_max_tries":0}`, http.StatusOK); vm["restart_max_tries"] != nil {
		t.Fatalf("the limit was not removed: %v", vm)
	}
	send("PUT", policy, `{"restart_policy":"always","restart_strategy":"fixed","restart_max_tries":-1}`, http.StatusBadRequest)
}

func TestHealthCheckAPIObserveOnly(t *testing.T) {
	handler, _, _ := setupHandlerWithStorage(t)
	send := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := doRequest(handler, method, path, json.RawMessage(body))
		if rec.Code != want {
			t.Fatalf("%s %s %s = %d %s, want %d", method, path, body, rec.Code, rec.Body, want)
		}
		var v map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return v
	}
	check := func(v map[string]any) map[string]any { t.Helper(); return v["health_check"].(map[string]any) }

	vm := send("POST", "/v1/vms", `{"name":"obs","health_check":{"http":{"port":8080},"observe_only":true}}`, http.StatusCreated)
	if c := check(vm); c["observe_only"] != true || c["max_restarts"] != nil {
		t.Fatalf("created = %v", c)
	}
	if c := check(send("GET", "/v1/vms/obs", "", http.StatusOK)); c["observe_only"] != true || c["max_restarts"] != nil {
		t.Fatalf("read back = %v", c)
	}
	for _, body := range []string{
		`{"name":"bad1","health_check":{"http":{"port":8080},"observe_only":true,"max_restarts":2}}`,
		`{"name":"bad2","health_check":{"http":{"port":8080},"observe_only":true,"max_restarts":-1}}`,
	} {
		send("POST", "/v1/vms", body, http.StatusBadRequest)
	}

	// The default stays restarting.
	vm = send("POST", "/v1/vms", `{"name":"def","health_check":{"http":{"port":8080}}}`, http.StatusCreated)
	if c := check(vm); c["observe_only"] != nil || c["max_restarts"] != 3.0 {
		t.Fatalf("default = %v", c)
	}
	const url = "/v1/vms/def/health-check"
	send("PUT", url, `{"http":{"port":8080},"observe_only":true,"max_restarts":1}`, http.StatusBadRequest)
	send("PUT", url, `{"http":{"port":8080},"observe_only":true,"max_restarts":-3}`, http.StatusBadRequest)
	send("PUT", url, `{"http":{"port":8080},"observe_only":true}`, http.StatusOK)
	if c := check(send("GET", "/v1/vms/def", "", http.StatusOK)); c["observe_only"] != true || c["max_restarts"] != nil {
		t.Fatalf("updated = %v", c)
	}
	send("PUT", url, `{"http":{"port":8080}}`, http.StatusOK)
	if c := check(send("GET", "/v1/vms/def", "", http.StatusOK)); c["observe_only"] != nil || c["max_restarts"] != 3.0 {
		t.Fatalf("switched back = %v", c)
	}
}

// Setting a command check runs commands in the VM, so vm:launch is not enough,
// on this host or through it.
func TestHealthCheckCommandNeedsExec(t *testing.T) {
	t.Parallel()
	const policy = `{"acls": [
		{"action": "allow", "src": ["acl-all"], "methods": ["*"], "paths": ["/v1/vms/*"]},
		{"action": "allow", "src": ["acl-put"], "methods": ["PUT"], "paths": ["/v1/vms/*"]}],
	"nexus": [
		{"principals": ["launch"], "capabilities": ["vm:launch"]},
		{"principals": ["both"], "capabilities": ["vm:launch", "vm:exec"]},
		{"principals": ["split"], "capabilities": ["vm:launch"]},
		{"principals": ["split"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["agent"]}},
		{"principals": ["someone"], "capabilities": ["vm:launch"], "limits": {"vm_device_classes": ["gpu", "npu", "device"]}}
	]}`
	const httpCheck, command = `{"http":{"port":80}}`, `{"command":["true"]}`
	for _, remote := range []bool{false, true} {
		for _, tc := range []struct {
			as, vm, body string
			want         int
		}{
			{"launch", "web", httpCheck, 200},
			{"launch", "web", `{"disabled":true}`, 200},
			{"launch", "web", command, 403},
			{"launch", "web", `{"Command":["true"]}`, 403},
			{"both", "web", command, 200},
			{"split", "agent", command, 200},
			{"split", "web", command, 403},
			{"split", "web", httpCheck, 200},
			{"acl-all", "web", command, 200},
			{"acl-put", "web", httpCheck, 200},
			{"acl-put", "web", command, 403},
		} {
			host := newScopeNode(t, policy, nil)
			front := host
			if remote {
				host = newScopeNode(t, "", nil)
				front = newScopeNode(t, policy, peerAt(host))
			}
			vms := map[string]*domain.VM{
				"web":   host.addVM(t, "web", "someone", false, "web"),
				"agent": host.addVM(t, "agent", "someone", false, "agent"),
			}
			code, out := request(t, front, tc.as, "PUT", "/v1/vms/"+tc.vm+"/health-check", tc.body)
			got := storedVM(t, host, vms[tc.vm].ID).HealthCheck
			// A differently cased name may also be refused as unknown.
			if strings.Contains(tc.body, "Command") && code == 422 {
				code = 403
			}
			if code != tc.want || (code == 403 && got != nil) || (code == 200 && (got == nil) != strings.Contains(tc.body, "disabled")) {
				t.Errorf("remote=%v %s sets %s on %s: %d %s, stored %+v", remote, tc.as, tc.body, tc.vm, code, out, got)
			}
		}
	}
}

// Creating or importing a VM with a command check runs commands in it as well,
// so it needs vm:exec on the new VM, as setting the check later does.
func TestNewVMHealthCheckCommandNeedsExec(t *testing.T) {
	t.Parallel()
	const policy = `{"nexus": [
		{"principals": ["launch"], "capabilities": ["vm:launch"]},
		{"principals": ["both"], "capabilities": ["vm:launch", "vm:exec"]},
		{"principals": ["split"], "capabilities": ["vm:launch"]},
		{"principals": ["split"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["agent"]}}
	]}`
	httpCheck := &domain.HealthCheck{HTTP: &domain.HTTPHealthCheck{Port: 80}}
	command := &domain.HealthCheck{Command: []string{"true"}}
	for _, tc := range []struct {
		as    string
		tags  []string
		check *domain.HealthCheck
		ok    bool
	}{
		{"launch", nil, httpCheck, true},
		{"launch", nil, command, false},
		{"both", nil, command, true},
		{"split", []string{"agent"}, command, true},
		{"split", []string{"web"}, command, false},
		{"split", []string{"web"}, httpCheck, true},
	} {
		n := newScopeNode(t, policy, nil)
		check, _ := json.Marshal(tc.check)
		want := map[bool]int{true: 201, false: 403}[tc.ok]
		what := fmt.Sprintf("%s with tags %v and check %s", tc.as, tc.tags, check)

		body, _ := json.Marshal(map[string]any{"name": "made", "tags": tc.tags, "health_check": tc.check})
		if code, out := request(t, n, tc.as, "POST", "/v1/vms", string(body)); code != want {
			t.Errorf("%s creates: %d %s", what, code, out)
		}
		body, _ = json.Marshal(map[string]any{"idempotency_key": "k", "name": "keyed", "tags": tc.tags, "health_check": tc.check})
		if code, out := request(t, n, tc.as, "POST", "/v1/keyed/vms", string(body)); code != want {
			t.Errorf("%s creates keyed: %d %s", what, code, out)
		}
		archive := healthArchive(t, "brought", tc.tags, tc.check)
		if code, out := request(t, n, tc.as, "POST", "/v1/vms/import", string(archive), "Content-Type", "application/octet-stream"); code != want {
			t.Errorf("%s imports: %d %s", what, code, out)
		}
		vms, err := n.store.List(context.Background(), domain.VMFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if wantVMs := map[bool]int{true: 3, false: 0}[tc.ok]; len(vms) != wantVMs {
			t.Errorf("%s left %d VMs, want %d", what, len(vms), wantVMs)
		}
	}
}

// A clone keeps its source's health check and gets no tags, so cloning a VM
// whose check runs a command needs vm:exec on the untagged clone.
func TestCloneHealthCheckCommandNeedsExec(t *testing.T) {
	t.Parallel()
	const policy = `{"nexus": [
		{"principals": ["launch"], "capabilities": ["vm:launch"]},
		{"principals": ["both"], "capabilities": ["vm:launch", "vm:exec"]},
		{"principals": ["split"], "capabilities": ["vm:launch"]},
		{"principals": ["split"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["agent"]}}
	]}`
	checks := map[string]*domain.HealthCheck{
		"http":    {HTTP: &domain.HTTPHealthCheck{Port: 80}},
		"command": {Command: []string{"true"}},
	}
	for _, tc := range []struct {
		as, check string
		ok        bool
	}{
		{"launch", "http", true},
		{"launch", "command", false},
		{"both", "command", true},
		{"split", "command", false},
		{"split", "http", true},
	} {
		n := newScopeNode(t, policy, nil)
		src, err := n.svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: "src", Owner: "someone", Tags: []string{"agent"}, HealthCheck: checks[tc.check]})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.svc.CreateSnapshot(context.Background(), src.ID, "s"); err != nil {
			t.Fatal(err)
		}
		want := map[bool]int{true: 201, false: 403}[tc.ok]
		if code, out := request(t, n, tc.as, "POST", "/v1/vms/src/snapshots/s/clone", `{"name":"copy"}`); code != want {
			t.Errorf("%s clones a VM with a %s check: %d %s, want %d", tc.as, tc.check, code, out, want)
		}
		_, err = n.store.GetByName(context.Background(), "copy")
		if (err == nil) != tc.ok {
			t.Errorf("%s clones a VM with a %s check: clone stored = %v", tc.as, tc.check, err == nil)
		}
	}
}
