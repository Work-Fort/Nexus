// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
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
		cmd.SetArgs(append([]string{"shares"}, tc.args...))
		if err := cmd.Execute(); (err != nil) != (tc.want == "") || sent != tc.want {
			t.Errorf("%v: sent %q, %v; want %q", tc.args, sent, err, tc.want)
		}
	}
}
