// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// slowStopRuntime's VMs ignore the stop signal until release is closed.
type slowStopRuntime struct {
	*mockRuntime
	release chan struct{}
}

func (r *slowStopRuntime) Stop(ctx context.Context, _ string, opts ...domain.StopOpt) error {
	var cfg domain.StopConfig
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Control == nil {
		return nil
	}
	if !cfg.Control.SkipSignal {
		cfg.Control.Signaled()
	}
	select {
	case <-r.release:
	case <-cfg.Control.Kill:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func slowStopServer(t *testing.T, timeout time.Duration) (*httptest.Server, *slowStopRuntime) {
	t.Helper()
	rt := &slowStopRuntime{mockRuntime: newMockRuntime(), release: make(chan struct{})}
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		DefaultImage: "alpine", DefaultRuntime: "runc", DetachOnShutdown: true,
	}))
	health := app.NewHealthService()
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = timeout, timeout
	srv.Start()
	t.Cleanup(func() { svc.Shutdown(context.Background()); srv.Close(); health.Stop() })
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "web", Shell: "/bin/sh"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	return srv, rt
}

func call(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type drainView struct {
	State         string  `json:"state"`
	Draining      bool    `json:"draining"`
	DrainDeadline *string `json:"drain_deadline"`
	StopGraceSec  int     `json:"stop_grace_sec"`
	StopHold      *bool   `json:"stop_hold"`
}

func viewVM(t *testing.T, base string) drainView {
	t.Helper()
	code, body := call(t, "GET", base+"/v1/vms/web", "")
	var v drainView
	if err := json.Unmarshal([]byte(body), &v); code != http.StatusOK || err != nil {
		t.Fatalf("get = %d %s (%v)", code, body, err)
	}
	return v
}

func TestStopVM_AsyncDrains(t *testing.T) {
	srv, rt := slowStopServer(t, 0)
	stop := srv.URL + "/v1/vms/web/stop"
	if code, body := call(t, "POST", stop, `{"grace_sec":1800,"async":true}`); code != http.StatusAccepted {
		t.Fatalf("async stop = %d %s", code, body)
	}
	if v := viewVM(t, srv.URL); v.State != "running" || !v.Draining || v.DrainDeadline == nil {
		t.Fatalf("draining vm = %+v", v)
	}
	if code, _ := call(t, "POST", stop, `{"async":true}`); code != http.StatusAccepted {
		t.Fatalf("repeated stop = %d", code)
	}
	if code, _ := call(t, "POST", srv.URL+"/v1/vms/web/start", ""); code != http.StatusConflict {
		t.Fatalf("start while draining = %d", code)
	}
	if code, _ := call(t, "PUT", srv.URL+"/v1/vms/web/image", `{"image":"new"}`); code != http.StatusConflict {
		t.Fatalf("image update while draining = %d", code)
	}
	close(rt.release)
	deadline := time.Now().Add(5 * time.Second)
	for viewVM(t, srv.URL).State != "stopped" {
		if time.Now().After(deadline) {
			t.Fatal("vm did not stop")
		}
		time.Sleep(time.Millisecond)
	}
	if v := viewVM(t, srv.URL); v.Draining || v.DrainDeadline != nil {
		t.Fatalf("stopped vm = %+v", v)
	}
}

// force cuts a long drain short: the stop returns although the VM never
// exits by itself.
func TestStopVM_ForceCutsDrainShort(t *testing.T) {
	srv, _ := slowStopServer(t, 0)
	stop := srv.URL + "/v1/vms/web/stop"
	if code, body := call(t, "POST", stop, `{"grace_sec":1800,"async":true}`); code != http.StatusAccepted {
		t.Fatalf("async stop = %d %s", code, body)
	}
	if code, body := call(t, "POST", stop, `{"force":true}`); code != http.StatusNoContent {
		t.Fatalf("force stop = %d %s", code, body)
	}
	if v := viewVM(t, srv.URL); v.State != "stopped" || v.Draining {
		t.Fatalf("vm after force stop = %+v", v)
	}
}

// A synchronous stop outlasts the server's read and write timeouts, with and
// without a body.
func TestStopVM_SyncOutlastsServerTimeouts(t *testing.T) {
	for _, body := range []string{"", `{"grace_sec":1800}`} {
		srv, rt := slowStopServer(t, 50*time.Millisecond)
		time.AfterFunc(200*time.Millisecond, func() { close(rt.release) })
		if code, resp := call(t, "POST", srv.URL+"/v1/vms/web/stop", body); code != http.StatusNoContent || resp != "" {
			t.Fatalf("stop with body %q = %d %q", body, code, resp)
		}
		if v := viewVM(t, srv.URL); v.State != "stopped" {
			t.Fatalf("after stop: %+v", v)
		}
	}
}

// stop_hold is always present: true from an explicit stop until the next start.
func TestStopVM_ShowsStopHold(t *testing.T) {
	srv, rt := slowStopServer(t, 0)
	close(rt.release)
	want := func(when string, hold bool) {
		t.Helper()
		if v := viewVM(t, srv.URL); v.StopHold == nil || *v.StopHold != hold {
			t.Fatalf("%s: vm = %+v, want stop_hold %v", when, v, hold)
		}
	}
	want("running", false)
	if code, body := call(t, "POST", srv.URL+"/v1/vms/web/stop", ""); code != http.StatusNoContent {
		t.Fatalf("stop = %d %s", code, body)
	}
	want("stopped", true)
	if code, body := call(t, "POST", srv.URL+"/v1/vms/web/start", ""); code != http.StatusNoContent {
		t.Fatalf("start = %d %s", code, body)
	}
	want("started again", false)
}

func TestStopGrace_SettingAndValidation(t *testing.T) {
	srv, _ := slowStopServer(t, 0)
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/v1/vms/web/stop", `{"grace_sec":0}`, http.StatusBadRequest},
		{"POST", "/v1/vms/web/stop", `{"grace_sec":-5,"async":true}`, http.StatusBadRequest},
		{"POST", "/v1/vms/web/stop", `{"grace_sec":3601}`, http.StatusBadRequest},
		{"POST", "/v1/vms/web/stop", `{"grace_sec":5,"force":true}`, http.StatusBadRequest},
		{"PATCH", "/v1/vms/web", `{"stop_grace_sec":-1}`, http.StatusBadRequest},
		{"PATCH", "/v1/vms/web", `{"stop_grace_sec":3601}`, http.StatusBadRequest},
		{"POST", "/v1/vms", `{"name":"bad","stop_grace_sec":3601}`, http.StatusBadRequest},
		{"POST", "/v1/vms", `{"name":"good","stop_grace_sec":3600}`, http.StatusCreated},
		{"PATCH", "/v1/vms/web", `{"stop_grace_sec":120}`, http.StatusOK},
	} {
		if code, body := call(t, tc.method, srv.URL+tc.path, tc.body); code != tc.want {
			t.Errorf("%s %s %s = %d %s, want %d", tc.method, tc.path, tc.body, code, body, tc.want)
		}
	}
	if v := viewVM(t, srv.URL); v.StopGraceSec != 120 || v.Draining || v.State != "running" {
		t.Fatalf("vm = %+v", v)
	}
	if code, _ := call(t, "PATCH", srv.URL+"/v1/vms/web", `{"stop_grace_sec":0}`); code != http.StatusOK || viewVM(t, srv.URL).StopGraceSec != 0 {
		t.Fatalf("reset = %d", code)
	}
}
