// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/client"
)

func TestHealthCheckCommands(t *testing.T) {
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = r.Method + " " + r.URL.Path + " " + string(b)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = io.WriteString(w, `{"id":"vm-1","name":"web","health_check":{"http":{"port":80,"path":"/"},"interval_sec":30}}`)
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		args string
		want string // what the request must contain; "" means a local error
	}{
		{"health-check web --http 8080/livez", `PUT /v1/vms/web/health-check {"http":{"port":8080,"path":"/livez"}}`},
		{"health-check web --http 8080 --interval 1m --timeout 5s --start-period 2m --timeout-threshold 10m --failures 4 --max-restarts 2",
			`{"http":{"port":8080,"path":"/"},"interval_sec":60,"timeout_sec":5,"start_period_sec":120,"failure_threshold":4,"timeout_threshold_sec":600,"max_restarts":2}`},
		{"health-check web --cmd probe --cmd=-q --cmd a,b --failure-exit-codes 1,2", `{"command":["probe","-q","a,b"],"failure_exit_codes":[1,2]}`},
		{"health-check web --off", `{"disabled":true}`},
		{"health-check web", ""},
		{"health-check web --off --http 80", ""},
		{"health-check web --off --interval 1m", ""},
		{"health-check web --interval 1m", ""},
		{"health-check web --http 80 --cmd probe", ""},
		{"health-check web --http livez", ""},
		{"health-check web --http 80 --interval 1500ms", ""},
		{"create web --health-http 80/livez --restart-max-tries 5", `"restart_max_tries":5,"health_check":{"http":{"port":80,"path":"/livez"}}`},
		{"create web --health-interval 1m", ""},
		{"create web --runtime io.containerd.kata.v2 --nested-containers", `"runtime":"io.containerd.kata.v2"`},
		{"create web --nested-containers", `"nested_containers":true`},
		{"restart-policy web always backoff --max-tries 3", `"restart_max_tries":3`},
		{"restart-policy web always backoff --max-tries 0", `"restart_max_tries":0`},
		{"restart-policy web always backoff", `{"restart_policy":"always","restart_strategy":"backoff"}`},
	} {
		sent = ""
		cmd := newVMCmd(&Runtime{Addr: srv.URL})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs(strings.Fields(tc.args))
		err := cmd.Execute()
		if tc.want == "" {
			if err == nil || sent != "" {
				t.Errorf("%s: err = %v, request %q; want a local error", tc.args, err, sent)
			}
		} else if err != nil || !strings.Contains(sent, tc.want) {
			t.Errorf("%s: sent %q, %v; want %q", tc.args, sent, err, tc.want)
		}
	}
}

func TestPrintHealth(t *testing.T) {
	var buf bytes.Buffer
	printHealth(&buf, &client.VM{})
	if buf.Len() != 0 {
		t.Errorf("a VM without a check prints %q", buf.String())
	}
	at := "2026-01-02T03:04:05Z"
	printHealth(&buf, &client.VM{
		HealthCheck: &client.HealthCheck{HTTP: &client.HTTPHealthCheck{Port: 80, Path: "/livez"}, IntervalSec: 30, MaxRestarts: 3},
		Health:      &client.Health{State: "unhealthy", Restarts: 3, GaveUp: true, LastFailure: "HTTP status 503", LastFailureAt: &at},
	})
	for _, want := range []string{"GET :80/livez every 30s", "unhealthy (gave up)", "3 of 3", "HTTP status 503 at " + at} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %q in %q", want, buf.String())
		}
	}
}
