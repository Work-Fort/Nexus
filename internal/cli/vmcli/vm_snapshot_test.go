// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// "nexus vm snapshot" does what the web page's Snapshots panel does.
func TestVMSnapshotCommands(t *testing.T) {
	const snap = `{"id":"s1","vm_id":"v1","name":"before-upgrade","created_at":"2026-12-31T00:00:00Z"}`
	for _, tt := range []struct {
		args          []string
		want          string
		status        int
		reply, output string
	}{
		{[]string{"snapshot", "list", "web"}, "GET /v1/vms/web/snapshots", 200, "[" + snap + "]", "s1 before-upgrade 2026-12-31T00:00:00Z"},
		{[]string{"snapshots", "list", "web"}, "GET /v1/vms/web/snapshots", 200, "[]", "ID NAME CREATED"},
		{[]string{"snapshot", "create", "web", "before-upgrade"}, `POST /v1/vms/web/snapshots {"name":"before-upgrade"}`, 201, snap, "Created snapshot before-upgrade (s1)"},
		{[]string{"snapshot", "restore", "web", "before-upgrade"}, "POST /v1/vms/web/snapshots/before-upgrade/restore", 204, "", "Restored web to snapshot before-upgrade"},
		{[]string{"snapshot", "delete", "web", "before-upgrade"}, "DELETE /v1/vms/web/snapshots/before-upgrade", 204, "", "Deleted snapshot before-upgrade of web"},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			status, reply := tt.status, tt.reply
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				got = strings.TrimSpace(r.Method + " " + r.URL.Path + " " + strings.TrimSpace(string(body)))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, reply)
			}))
			t.Cleanup(srv.Close)
			run := func() (string, error) {
				var out bytes.Buffer
				cmd := newVMCmd(&Runtime{Addr: srv.URL})
				cmd.SilenceUsage, cmd.SilenceErrors = true, true
				cmd.SetOut(&out)
				cmd.SetArgs(tt.args)
				err := cmd.Execute()
				return strings.Join(strings.Fields(out.String()), " "), err
			}
			out, err := run()
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("request = %q, want %q", got, tt.want)
			}
			if !strings.Contains(out, tt.output) {
				t.Errorf("output = %q, want %q", out, tt.output)
			}
			status, reply = http.StatusForbidden, `{"title":"forbidden","detail":"no vm:launch"}`
			if _, err := run(); err == nil || !strings.Contains(err.Error(), "no vm:launch") {
				t.Errorf("refused: err = %v", err)
			}
		})
	}
}
