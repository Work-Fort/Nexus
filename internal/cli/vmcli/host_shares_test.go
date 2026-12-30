// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestHostSharesCommand(t *testing.T) {
	const body = `[` +
		`{"name":"accounts","container_path":"/run/accounts","writable":true,"allow_subpaths":true,"subpaths_only":true,"restricted":true,"attachable":true,"attachable_subpaths":["team-a","team-c/x"]},` +
		`{"name":"cache","container_path":"/cache","writable":true,"restricted":true,"attachable":false},` +
		`{"name":"models","container_path":"/models","auto_attach":true,"attachable":true}]`
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Method + " " + r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	cmd := newHostSharesCmd(&Runtime{Addr: srv.URL})
	cmd.SetOut(&out)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got != "GET /v1/host-shares" {
		t.Errorf("request = %q", got)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		lines = append(lines, strings.Join(strings.Fields(l), " "))
	}
	want := []string{
		"NAME MODE PATH ATTACH ATTACHABLE",
		"accounts rw /run/accounts subpaths-only,restricted accounts/team-a,accounts/team-c/x",
		"cache rw /cache restricted no",
		"models ro /models auto yes",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("output =\n%q\nwant\n%q", lines, want)
	}
}
