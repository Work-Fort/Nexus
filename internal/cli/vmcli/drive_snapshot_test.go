// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/client"
)

func TestDriveSnapshotCommandRequests(t *testing.T) {
	tests := []struct {
		args       []string
		wantMethod string
		wantURI    string
		want       map[string]any // nil: no body expected
		status     int
		reply      string
	}{
		{
			args: []string{"snapshot", "list"}, wantMethod: http.MethodGet, wantURI: "/v1/drive-snapshots", reply: `[]`,
		},
		{
			args: []string{"snapshot", "list", "data", "--deleted"}, wantMethod: http.MethodGet,
			wantURI: "/v1/drive-snapshots?deleted=true&drive=data", reply: `[]`,
		},
		{
			args: []string{"snapshot", "create", "data"}, wantMethod: http.MethodPost, wantURI: "/v1/drive-snapshots",
			want: map[string]any{"drive": "data"}, status: http.StatusCreated,
		},
		{
			args: []string{"snapshot", "create", "data", "before-upgrade", "--expires-in", "72h"}, wantMethod: http.MethodPost,
			wantURI: "/v1/drive-snapshots", want: map[string]any{"drive": "data", "name": "before-upgrade", "expires_in": "72h"},
			status: http.StatusCreated,
		},
		{
			args: []string{"snapshot", "get", "ds1"}, wantMethod: http.MethodGet, wantURI: "/v1/drive-snapshots/ds1",
		},
		{
			args:       []string{"snapshot", "restore", "ds1", "data-restored", "--mount-path", "/r", "--owner", "agent-a", "--tag", "t1"},
			wantMethod: http.MethodPost, wantURI: "/v1/drive-snapshots/ds1/restore",
			want:   map[string]any{"name": "data-restored", "mount_path": "/r", "owner": "agent-a", "tags": []any{"t1"}},
			status: http.StatusCreated,
		},
		{
			args: []string{"snapshot", "rollback", "ds1"}, wantMethod: http.MethodPost, wantURI: "/v1/drive-snapshots/ds1/rollback",
			reply: `{"drive":{"id":"d1","name":"data"},"pre_rollback_snapshot":{"id":"ds2","name":"pre-rollback-1"}}`,
		},
		{
			args: []string{"snapshot", "expire", "ds1", "never"}, wantMethod: http.MethodPatch, wantURI: "/v1/drive-snapshots/ds1",
			want: map[string]any{"expires_at": "never"},
		},
		{
			args: []string{"snapshot", "expire", "ds1", "2027-01-31T00:00:00Z"}, wantMethod: http.MethodPatch,
			wantURI: "/v1/drive-snapshots/ds1", want: map[string]any{"expires_at": "2027-01-31T00:00:00Z"},
		},
		{
			args: []string{"snapshot", "delete", "ds1"}, wantMethod: http.MethodDelete, wantURI: "/v1/drive-snapshots/ds1",
			status: http.StatusNoContent,
		},
		{
			args: []string{"schedule", "list"}, wantMethod: http.MethodGet, wantURI: "/v1/drive-snapshot-schedules", reply: `[]`,
		},
		{
			args: []string{"schedule", "create", "agent-state", "--tag", "agent-state", "--interval", "1h", "--keep", "48",
				"--max-age", "168h", "--snapshot-space", "10Gi"},
			wantMethod: http.MethodPost, wantURI: "/v1/drive-snapshot-schedules",
			want: map[string]any{
				"name": "agent-state", "tags": []any{"agent-state"}, "interval": "1h", "keep": float64(48),
				"max_age": "168h", "snapshot_space_bytes": float64(10 << 30),
			},
			status: http.StatusCreated,
		},
		{
			args:       []string{"schedule", "create", "nightly", "--all", "--interval", "24h", "--offset", "3h", "--keep", "7", "--paused"},
			wantMethod: http.MethodPost, wantURI: "/v1/drive-snapshot-schedules",
			want: map[string]any{
				"name": "nightly", "all": true, "interval": "24h", "offset": "3h", "keep": float64(7), "enabled": false,
			},
			status: http.StatusCreated,
		},
		{
			args:       []string{"schedule", "update", "nightly", "--keep", "14", "--snapshot-space", "0"},
			wantMethod: http.MethodPatch, wantURI: "/v1/drive-snapshot-schedules/nightly",
			want: map[string]any{"keep": float64(14), "snapshot_space_bytes": float64(0)},
		},
		{
			args: []string{"schedule", "pause", "nightly"}, wantMethod: http.MethodPatch,
			wantURI: "/v1/drive-snapshot-schedules/nightly", want: map[string]any{"enabled": false},
		},
		{
			args: []string{"schedule", "resume", "nightly"}, wantMethod: http.MethodPatch,
			wantURI: "/v1/drive-snapshot-schedules/nightly", want: map[string]any{"enabled": true},
		},
		{
			args: []string{"schedule", "delete", "nightly"}, wantMethod: http.MethodDelete,
			wantURI: "/v1/drive-snapshot-schedules/nightly?snapshots=keep", status: http.StatusNoContent,
		},
		{
			args: []string{"schedule", "delete", "nightly", "--delete-snapshots"}, wantMethod: http.MethodDelete,
			wantURI: "/v1/drive-snapshot-schedules/nightly?snapshots=delete", status: http.StatusNoContent,
		},
		{
			args: []string{"snapshot-space", "data", "20Gi"}, wantMethod: http.MethodPut, wantURI: "/v1/drives/data/snapshot-space",
			want: map[string]any{"bytes": float64(20 << 30)},
		},
	}
	for _, tt := range tests {
		var method, uri string
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method, uri = r.Method, r.URL.RequestURI()
			body = nil
			if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Errorf("%v: decode body: %v", tt.args, err)
				}
			}
			if tt.status != 0 {
				w.WriteHeader(tt.status)
			}
			if tt.status == http.StatusNoContent {
				return
			}
			reply := tt.reply
			if reply == "" {
				reply = `{"id":"x1","name":"data"}`
			}
			_, _ = io.WriteString(w, reply)
		}))
		cmd := newDriveCmd(&Runtime{Addr: srv.URL, JSON: true})
		cmd.SetArgs(tt.args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err != nil {
			t.Errorf("%v: %v", tt.args, err)
		}
		srv.Close()
		if method != tt.wantMethod || uri != tt.wantURI || !reflect.DeepEqual(body, tt.want) {
			t.Errorf("%v: got %s %s %v, want %s %s %v", tt.args, method, uri, body, tt.wantMethod, tt.wantURI, tt.want)
		}
	}
}

func TestDriveScheduleCreateRejectsAllWithSelector(t *testing.T) {
	cmd := newDriveCmd(&Runtime{Addr: "http://127.0.0.1:1", JSON: true})
	cmd.SetArgs([]string{"schedule", "create", "x", "--all", "--owner", "a", "--interval", "1h", "--keep", "1"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err == nil {
		t.Fatal("--all together with --owner was accepted")
	}
}

func TestParseSnapshotExpiry(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if at, err := parseSnapshotExpiry("never", now); err != nil || at != nil {
		t.Errorf("never: %v %v", at, err)
	}
	if at, err := parseSnapshotExpiry("72h", now); err != nil || !at.Equal(now.Add(72*time.Hour)) {
		t.Errorf("72h: %v %v", at, err)
	}
	if at, err := parseSnapshotExpiry("2027-01-31T00:00:00Z", now); err != nil || at.Year() != 2027 {
		t.Errorf("rfc3339: %v %v", at, err)
	}
	for _, bad := range []string{"", "soon", "-1h"} {
		if _, err := parseSnapshotExpiry(bad, now); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseSnapshotSpace(t *testing.T) {
	for in, want := range map[string]uint64{"0": 0, "10Gi": 10 << 30, "20G": 20e9} {
		if got, err := parseSnapshotSpace(in); err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, err, want)
		}
	}
	if _, err := parseSnapshotSpace("lots"); err == nil {
		t.Error("\"lots\" accepted")
	}
}

func TestScheduleSelectorColumn(t *testing.T) {
	for want, sc := range map[string]client.DriveSnapshotSchedule{
		"all drives":            {All: true},
		"drive d1":              {DriveID: "d1"},
		"owner a or tags t1,t2": {Owner: "a", Tags: []string{"t1", "t2"}},
		"tags agent-state":      {Tags: []string{"agent-state"}},
	} {
		if got := scheduleSelector(sc); got != want {
			t.Errorf("scheduleSelector(%+v) = %q, want %q", sc, got, want)
		}
	}
}

func TestRemainingSnapshotsNote(t *testing.T) {
	later := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		reply string
		want  string
	}{
		{`[]`, ""},
		{`[{"id":"a","expires_at":"2027-01-01T00:00:00Z"},{"id":"b","expires_at":"` + later.Format(time.RFC3339) + `"}]`,
			"2 snapshots remain, kept until 2027-01-05T00:00:00Z"},
		{`[{"id":"a","kind":"pre-delete"}]`, "1 snapshot remains, kept until an admin deletes it"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("drive") != "d1" {
				t.Errorf("listed %s", r.URL.RequestURI())
			}
			_, _ = io.WriteString(w, tt.reply)
		}))
		got := remainingSnapshotsNote(t.Context(), client.New(srv.URL), "d1")
		srv.Close()
		if !strings.HasPrefix(got, tt.want) || (tt.want == "") != (got == "") {
			t.Errorf("reply %s: got %q, want prefix %q", tt.reply, got, tt.want)
		}
	}
}
