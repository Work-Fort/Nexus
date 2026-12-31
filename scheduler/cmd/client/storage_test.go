// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

// runAgainst runs cmd's args against h and returns the output, its lines' runs of blanks made one.
func runAgainst(t *testing.T, build func(func() *api.Client) *cobra.Command, h http.HandlerFunc, args ...string) (string, error) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	cmd := build(func() *api.Client { return api.New(srv.URL) })
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	var lines []string
	for l := range strings.Lines(out.String()) {
		lines = append(lines, strings.Join(strings.Fields(l), " "))
	}
	return strings.Join(lines, "\n"), err
}

func TestStorageUsageCommand(t *testing.T) {
	const drives = `{"kind":"drive","id":"d1","name":"data","live_bytes":"2147483648"}`
	const jobs = `{"kind":"artifact","id":"j1","live_bytes":"1048576"},{"kind":"artifact","id":"j2","live_bytes":"1048576"}`
	const staleNote = "Some drive sizes are out of date while filesystem quotas rescan."
	for _, tt := range []struct {
		name, first, second string
		vmStatus            int
		want                []string
	}{
		{"two pages", `{"service":"nexus","buckets":[` + drives + `],"next_page_token":"p2"}`, `{"service":"nexus","buckets":[` + jobs + `]}`, 200,
			[]string{"CATEGORY COUNT USED", "Jobs 2 2.0 MiB", "VMs 2 -", "Drives 1 2.0 GiB"}},
		{"nothing stored, no VM service", `{"service":"nexus"}`, "", 404,
			[]string{"CATEGORY COUNT USED", "Jobs 0 0 B", "VMs - -", "Drives 0 0 B"}},
		{"stale quotas", `{"service":"nexus","incomplete":true,"incomplete_reason":"STORAGE_INCOMPLETE_REASON_STALE","buckets":[` + jobs + `]}`, "", 200,
			[]string{"CATEGORY COUNT USED", "Jobs 2 2.0 MiB", "VMs 2 -", "Drives - -", staleNote}},
		{"not measured is not stale", `{"service":"nexus","incomplete":true,"incomplete_reason":"STORAGE_INCOMPLETE_REASON_NOT_MEASURED","buckets":[` + drives + `]}`, "", 200,
			[]string{"CATEGORY COUNT USED", "Jobs 0 0 B", "VMs 2 -", "Drives 1 2.0 GiB"}},
		{"unavailable", `{"service":"nexus","incomplete":true,"incomplete_reason":"STORAGE_INCOMPLETE_REASON_STORAGE_UNAVAILABLE"}`, "", 200,
			[]string{"CATEGORY COUNT USED", "Jobs - -", "VMs 2 -", "Drives - -"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runAgainst(t, storageCmd, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/v1/vms":
					w.WriteHeader(tt.vmStatus)
					_, _ = io.WriteString(w, `[{"id":"a"},{"id":"b"}]`)
				case r.URL.Query().Get("page_token") == "p2":
					_, _ = io.WriteString(w, tt.second)
				default:
					_, _ = io.WriteString(w, tt.first)
				}
			}, "usage")
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Split(out, "\n"); !slices.Equal(got, tt.want) {
				t.Errorf("output =\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}

// The NFS and member commands do what the buttons of the web page's tabs do.
func TestStorageNFSAndMemberCommands(t *testing.T) {
	const mounts = `{"mounts":[{"name":"models","mount_point":"/mnt/models","mounted":true,"active_transport":"rdma","source":"a:/m"},{"name":"old","mount_point":"/mnt/old","mounted":false}]}`
	storage, node := storageCmd, nodeCmd
	for _, tt := range []struct {
		cmd                 func(func() *api.Client) *cobra.Command
		args                []string
		want, reply, output string
	}{
		{storage, []string{"nfs", "list"}, "GET /v1/storage/nfs", mounts, "NAME MOUNT POINT TRANSPORT STATUS SOURCE\nmodels /mnt/models rdma mounted a:/m\nold /mnt/old - not mounted -"},
		{storage, []string{"nfs", "mount", "models"}, `POST /v1/storage/nfs/mount {"name":"models"}`, mounts, "models /mnt/models rdma mounted a:/m"},
		{storage, []string{"nfs", "unmount", "models"}, `POST /v1/storage/nfs/unmount {"lazy":false,"name":"models"}`, `{"status":"unmounted"}`, "unmounted models"},
		{node, []string{"member", "list"}, "GET /v1/cluster/state", `{"nodes":[{"id":"n1","raft_id":1,"role":"voter","addr":"https://n1:8377","cordoned":true}]}`, "ID RAFT ID ROLE ADDRESS STATUS\nn1 1 voter https://n1:8377 cordoned"},
		{node, []string{"member", "add", "n2", "https://n2:8377", "--role", "witness"}, `POST /v1/cluster/members {"addr":"https://n2:8377","id":"n2","role":"witness"}`, `{"members":[]}`, "added member n2 (witness)"},
		{node, []string{"member", "remove", "n2"}, "DELETE /v1/cluster/members/n2", `{"members":[]}`, "removed member n2"},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			var got string
			out, err := runAgainst(t, tt.cmd, func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				got = strings.TrimSpace(r.Method + " " + r.URL.Path + " " + string(body))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tt.reply)
			}, tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("request = %q, want %q", got, tt.want)
			}
			if !strings.Contains(out, tt.output) {
				t.Errorf("output = %q, want %q", out, tt.output)
			}
			if _, err := runAgainst(t, tt.cmd, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"title":"forbidden","detail":"needs node:admin","status":403}`)
			}, tt.args...); err == nil || !strings.Contains(err.Error(), "needs node:admin") {
				t.Errorf("refused: err = %v", err)
			}
		})
	}
	if _, err := runAgainst(t, nodeCmd, func(http.ResponseWriter, *http.Request) { t.Error("sent an invalid role") }, "member", "add", "n2", "x", "--role", "king"); err == nil {
		t.Error("an unknown role was accepted")
	}
}
