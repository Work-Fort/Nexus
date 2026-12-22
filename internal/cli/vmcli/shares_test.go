// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/Work-Fort/Nexus/client"
)

func TestSharesCommand(t *testing.T) {
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = r.Method + " " + r.URL.Path + " " + string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"vm-1","name":"web","shares":["models"]}`)
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		args []string
		want string // "" = a local error
	}{
		{[]string{"web"}, `GET /v1/vms/web `},
		{[]string{"web", "--add", "acc/a", "--add", "acc/b", "--remove", "models"}, `PATCH /v1/vms/web/shares {"add":["acc/a","acc/b"],"remove":["models"]}`},
		{[]string{"web", "--remove", "acc/a"}, `PATCH /v1/vms/web/shares {"remove":["acc/a"]}`},
		{[]string{"web", "--set", "acc/a,models"}, `PUT /v1/vms/web/shares {"shares":["acc/a","models"]}`},
		{[]string{"web", "--set", ""}, `PUT /v1/vms/web/shares {"shares":[]}`},
		{[]string{"web", "--add", ""}, ""},
		{[]string{"web", "--set", "a", "--add", "b"}, ""},
		{[]string{"web", "--set", "a", "--remove", "b"}, ""},
		{nil, ""},
	} {
		sent = ""
		cmd := newVMCmd(&Runtime{Addr: srv.URL})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetOut(io.Discard)
		cmd.SetArgs(append([]string{"shares"}, tc.args...))
		if err := cmd.Execute(); (err != nil) != (tc.want == "") || sent != tc.want {
			t.Errorf("%v: sent %q, %v; want %q", tc.args, sent, err, tc.want)
		}
	}
}

func TestSharesShowMode(t *testing.T) {
	const body = `{"id":"vm-1","name":"web","shares":["models","cache","old"],` +
		`"share_mounts":[{"entry":"models","container_path":"/models","writable":false},` +
		`{"entry":"cache","container_path":"/cache","writable":true}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	cmd := newVMCmd(&Runtime{Addr: srv.URL})
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"shares", "web"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		lines = append(lines, strings.Join(strings.Fields(l), " "))
	}
	want := []string{"models ro /models", "cache rw /cache", "old ?"}
	if !slices.Equal(lines, want) {
		t.Errorf("output = %q, want %q", lines, want)
	}

	var vm client.VM
	if err := json.Unmarshal([]byte(body), &vm); err != nil {
		t.Fatal(err)
	}
	var detail bytes.Buffer
	w := tabwriter.NewWriter(&detail, 0, 4, 2, ' ', 0)
	printVMDetail(w, &vm)
	_ = w.Flush()
	if want := "Shares: models (ro at /models), cache (rw at /cache), old (?)"; !strings.Contains(strings.Join(strings.Fields(detail.String()), " "), want) {
		t.Errorf("vm get output lacks %q:\n%s", want, detail.String())
	}
}
