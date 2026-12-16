// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/client"
)

func TestConsoleReportsWhyItWasRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "exec failed: no such cgroup", http.StatusBadRequest)
	}))
	defer srv.Close()
	rt := &Runtime{ClientFn: func() *client.Client { return client.New(srv.URL) }}
	err := runConsole(rt, "box", "", 80, 24)
	if err == nil || !strings.Contains(err.Error(), "no such cgroup") {
		t.Fatalf("err = %v, want the server's reason", err)
	}
}
