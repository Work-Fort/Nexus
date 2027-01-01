// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

func TestNodeCLICommands(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/node/status":
			_, _ = io.WriteString(w, `{"name":"node-a","schedule":{"cordoned":false,"ephemeral":false,"taints":[]},"consensus":{"enabled":true,"leader":true,"leader_id":"node-a","term":3}}`)
		case "/v1/node/lend":
			_, _ = io.WriteString(w, `{"mode":"lending","borrowed_preemptible_gib":16}`)
		case "/v1/node/reclaim":
			_, _ = io.WriteString(w, `{"mode":"reserved","evicted_job_ids":["j1"]}`)
		case "/v1/node/taints":
			_, _ = io.WriteString(w, `{"name":"node-a","taints":[{"key":"maint","value":"1","effect":"NoExecute"}]}`)
		case "/v1/node/cordon":
			_, _ = io.WriteString(w, `{"name":"node-a","cordoned":true}`)
		case "/v1/node/drain":
			_, _ = io.WriteString(w, `{"node":"node-a","cordoned":true,"evict_immediate":["j1"],"wait_graceful":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cmd := nodeCmd(func() *api.Client { return api.New(srv.URL) })
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"status"}, "node node-a: cordoned=false ephemeral=false taints=0 raft_term=3 leader=true (node-a)"},
		{[]string{"lend"}, "lend: memory=lending borrowed_preemptible=16 GiB"},
		{[]string{"reclaim"}, "reclaim: memory=reserved evicted=1"},
		{[]string{"taint", "maint=1:NoExecute"}, "taints updated (1 configured)"},
		{[]string{"cordon"}, "node cordoned"},
		{[]string{"uncordon"}, "node uncordoned"},
		{[]string{"drain", "--target", "node-a"}, "drain node-a: cordoned=true evict_immediate=[j1]"},
	} {
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(tc.args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("node %v: %v", tc.args, err)
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("node %v output = %q, want %q", tc.args, out.String(), tc.want)
		}
	}

	var sawCordonFalse bool
	for _, s := range seen {
		if strings.Contains(s, `POST /v1/node/cordon {"cordoned":false}`) {
			sawCordonFalse = true
		}
	}
	if !sawCordonFalse {
		t.Fatalf("expected uncordon to send cordoned=false; requests=%v", seen)
	}

	// Verify bad taint fails locally without hitting server.
	cmd.SetArgs([]string{"taint", "badformat"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected parseTaintArg error")
	}
	_ = json.NewDecoder
}

func TestNodeStatusShowsStorageWarnings(t *testing.T) {
	for name, tc := range map[string]struct{ extra, want string }{
		"none": {"", "node node-a: cordoned=false ephemeral=false taints=0\n"},
		"one": {`,"storage_warnings":["drives share a filesystem"]`,
			"node node-a: cordoned=false ephemeral=false taints=0\nstorage warning: drives share a filesystem\n"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"name":"node-a"`+tc.extra+`}`)
			}))
			t.Cleanup(srv.Close)
			cmd := nodeCmd(func() *api.Client { return api.New(srv.URL) })
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"status"})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if out.String() != tc.want {
				t.Fatalf("output %q, want %q", out.String(), tc.want)
			}
		})
	}
}
