// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/Work-Fort/Nexus/client"
)

func TestNewCommandsAndListVMs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vms" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"vm-1","name":"alpha","state":"running","ip":"172.16.0.2"}]`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	rt := &Runtime{Addr: srv.URL, JSON: true}
	cmds := NewCommands(rt)
	if len(cmds) != 6 {
		t.Fatalf("expected 6 top-level VM CLI commands, got %d", len(cmds))
	}
	vmCmd := cmds[0]
	vmCmd.SetArgs([]string{"list"})
	if err := vmCmd.Execute(); err != nil {
		t.Fatalf("vm list: %v", err)
	}
}

func TestStopAndStopGraceCommands(t *testing.T) {
	var method, path, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, path, body = r.Method, r.URL.Path, string(b)
		switch {
		case r.Method == http.MethodPatch:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"vm-1","name":"web","stop_grace_sec":300}`)
		case strings.Contains(body, "async"):
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		args     []string
		want     string // method path body
		wantFail bool
	}{
		{args: []string{"stop", "web"}, want: "POST /v1/vms/web/stop "},
		{args: []string{"stop", "web", "--grace", "30m", "--async"}, want: `POST /v1/vms/web/stop {"grace_sec":1800,"async":true}`},
		{args: []string{"stop", "web", "--grace", "0s"}, want: `POST /v1/vms/web/stop {"grace_sec":0}`},
		{args: []string{"stop-grace", "web", "5m"}, want: `PATCH /v1/vms/web {"stop_grace_sec":300}`},
		{args: []string{"stop", "web", "--grace", "1500ms"}, wantFail: true},
		{args: []string{"stop", "web", "--grace", ""}, wantFail: true},
		{args: []string{"create", "web", "--stop-grace", "-1s"}, wantFail: true},
	} {
		method, path, body = "", "", ""
		cmd := newVMCmd(&Runtime{Addr: srv.URL})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs(tc.args)
		err := cmd.Execute()
		if tc.wantFail {
			if err == nil || method != "" {
				t.Errorf("%v: err = %v, request %q; want a local error", tc.args, err, method)
			}
			continue
		}
		if got := method + " " + path + " " + body; err != nil || got != tc.want {
			t.Errorf("%v: sent %q, %v; want %q", tc.args, got, err, tc.want)
		}
	}
}

func TestDisplayState(t *testing.T) {
	if got := displayState(&client.VM{State: "running", Draining: true}); got != "draining" {
		t.Errorf("draining vm shown as %q", got)
	}
	if got := displayState(&client.VM{State: "running"}); got != "running" {
		t.Errorf("running vm shown as %q", got)
	}
}

func TestPrintVMDetail_StopHold(t *testing.T) {
	for _, hold := range []bool{true, false} {
		var out strings.Builder
		w := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		printVMDetail(w, &client.VM{Name: "web", State: "stopped", StopHold: hold})
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		shown := false
		for line := range strings.Lines(out.String()) {
			if label, value, _ := strings.Cut(line, ":"); label == "Stop Hold" {
				shown = strings.TrimSpace(value) == "true"
			}
		}
		if shown != hold {
			t.Errorf("hold=%v: detail =\n%s", hold, out.String())
		}
	}
}
