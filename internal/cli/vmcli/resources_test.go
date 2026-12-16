// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUpdateResourcesCommand(t *testing.T) {
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = r.Method + " " + r.URL.Path + " " + string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"vm-1","name":"web","cores":4}`)
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		args []string
		want string // "" = a local error
	}{
		{[]string{"web", "--cores", "4"}, `PUT /v1/vms/web/resources {"cores":4}`},
		{[]string{"web", "--memory", "8"}, `PUT /v1/vms/web/resources {"memory_gib":8}`},
		{[]string{"web", "--memory-gib", "8", "--cores", "0"}, `PUT /v1/vms/web/resources {"cores":0,"memory_gib":8}`},
		{[]string{"web"}, ""},
	} {
		sent = ""
		cmd := newVMCmd(&Runtime{Addr: srv.URL})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs(append([]string{"update-resources"}, tc.args...))
		if err := cmd.Execute(); (err != nil) != (tc.want == "") || sent != tc.want {
			t.Errorf("%v: sent %q, %v; want %q", tc.args, sent, err, tc.want)
		}
	}
}
