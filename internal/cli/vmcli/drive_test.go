// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
)

func TestDriveAttachAndCloneRequests(t *testing.T) {
	tests := []struct {
		args     []string
		wantPath string
		want     map[string]any
	}{
		{
			args:     []string{"attach", "data", "--vm", "vm1"},
			wantPath: "/v1/drives/data/attach",
			want:     map[string]any{"vm_id": "vm1"},
		},
		{
			args:     []string{"attach", "data", "--vm", "vm1", "--read-only"},
			wantPath: "/v1/drives/data/attach",
			want:     map[string]any{"vm_id": "vm1", "read_only": true},
		},
		{
			args:     []string{"clone", "src", "dst"},
			wantPath: "/v1/drives/clone",
			want:     map[string]any{"source_volume_ref": "src", "name": "dst"},
		},
		{
			args: []string{"clone", "src", "dst", "--mount-path", "/m", "--snapshot-name", "s", "--allow-live"},
			want: map[string]any{
				"source_volume_ref": "src", "name": "dst",
				"mount_path": "/m", "snapshot_name": "s", "allow_live": true,
			},
			wantPath: "/v1/drives/clone",
		},
	}
	for _, tt := range tests {
		var path string
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			if path == "/v1/drives/clone" {
				w.WriteHeader(http.StatusCreated)
			}
			_, _ = io.WriteString(w, `{"id":"d1","name":"dst"}`)
		}))
		cmd := newDriveCmd(&Runtime{Addr: srv.URL, JSON: true})
		cmd.SetArgs(tt.args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err != nil {
			t.Errorf("%v: %v", tt.args, err)
		}
		srv.Close()
		if path != tt.wantPath || !reflect.DeepEqual(body, tt.want) {
			t.Errorf("%v: got %s %v, want %s %v", tt.args, path, body, tt.wantPath, tt.want)
		}
	}
}

func TestDrivePinHotRequests(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want map[string]any
	}{
		{[]string{"pin-hot", "data"}, map[string]any{"pin_hot": true}},
		{[]string{"pin-hot", "data", "--unpin"}, map[string]any{"pin_hot": false}},
	} {
		var method, path string
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method, path = r.Method, r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			_, _ = io.WriteString(w, `{"id":"d1","name":"data","tier":"hot"}`)
		}))
		cmd := newDriveCmd(&Runtime{Addr: srv.URL, JSON: true})
		cmd.SetArgs(tt.args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err != nil {
			t.Errorf("%v: %v", tt.args, err)
		}
		srv.Close()
		if method != http.MethodPut || path != "/v1/drives/data/pin-hot" || !reflect.DeepEqual(body, tt.want) {
			t.Errorf("%v: got %s %s %v, want %v", tt.args, method, path, body, tt.want)
		}
	}
}

func TestDriveTierColumn(t *testing.T) {
	for want, d := range map[string]client.Drive{
		"hot":           {},
		"cold":          {Tier: "cold"},
		"cold (pinned)": {Tier: "cold", PinHot: true},
	} {
		if got := driveTierColumn(d); got != want {
			t.Errorf("driveTierColumn(%+v) = %q, want %q", d, got, want)
		}
	}
}

func TestDriveColdInit(t *testing.T) {
	dir := t.TempDir()
	cmd := newDriveColdInitCmd()
	cmd.SetArgs([]string{dir})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, storage.ColdStoreMarker)); err != nil {
		t.Fatalf("marker not written: %v", err)
	}
	cmd = newDriveColdInitCmd()
	cmd.SetArgs([]string{filepath.Join(dir, "missing")})
	if err := cmd.Execute(); err == nil {
		t.Fatal("cold-init of a missing directory succeeded")
	}
}
