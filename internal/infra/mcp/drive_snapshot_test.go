// SPDX-License-Identifier: Apache-2.0
package mcp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// snapStorage is a minimal in-memory domain.Storage with drive snapshots.
type snapStorage struct {
	volumes   map[string]bool
	snapshots map[string]bool
}

func (s *snapStorage) CreateVolume(_ context.Context, name string, _ uint64) (string, error) {
	s.volumes[name] = true
	return "/fake/" + name, nil
}
func (s *snapStorage) DeleteVolume(_ context.Context, name string) error {
	delete(s.volumes, name)
	return nil
}
func (s *snapStorage) VolumePath(name string) string                        { return "/fake/" + name }
func (s *snapStorage) SetVolumeQuota(context.Context, string, uint64) error { return nil }
func (s *snapStorage) SendVolume(context.Context, string, io.Writer) error  { return nil }
func (s *snapStorage) ReceiveVolume(context.Context, string, io.Reader, uint64) error {
	return nil
}
func (s *snapStorage) SnapshotVolume(context.Context, string, string) error { return nil }
func (s *snapStorage) RestoreVolume(context.Context, string, string) error  { return nil }
func (s *snapStorage) CloneVolume(context.Context, string, string) error    { return nil }
func (s *snapStorage) DeleteVolumeSnapshot(context.Context, string) error   { return nil }
func (s *snapStorage) SendVolumeSnapshot(context.Context, string, io.Writer) error {
	return nil
}
func (s *snapStorage) SnapshotDrive(_ context.Context, vol, driveID, snapID string) error {
	if !s.volumes[vol] {
		return fmt.Errorf("volume %s not found", vol)
	}
	s.snapshots[driveID+"/"+snapID] = true
	return nil
}
func (s *snapStorage) DeleteDriveSnapshot(_ context.Context, driveID, snapID string) error {
	delete(s.snapshots, driveID+"/"+snapID)
	return nil
}
func (s *snapStorage) CloneFromDriveSnapshot(_ context.Context, driveID, snapID, vol string) error {
	if !s.snapshots[driveID+"/"+snapID] {
		return fmt.Errorf("drive snapshot not found")
	}
	s.volumes[vol] = true
	return nil
}
func (s *snapStorage) RollbackFromDriveSnapshot(_ context.Context, driveID, snapID, _ string) error {
	if !s.snapshots[driveID+"/"+snapID] {
		return fmt.Errorf("drive snapshot not found")
	}
	return nil
}

func newSnapshotMCPServer(t *testing.T) *server.MCPServer {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, nil, &cni.NoopNetwork{},
		app.WithStorage(store, &snapStorage{volumes: map[string]bool{}, snapshots: map[string]bool{}}),
		app.WithDriveSnapshotStore(store), app.WithDriveSnapshotScheduleStore(store))
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	nexusmcp.RegisterTools(s, svc, nil)
	return s
}

// callTool calls an MCP tool and returns its text and whether it failed.
func callTool(t *testing.T, s *server.MCPServer, name string, args map[string]any) (string, bool) {
	t.Helper()
	msg, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s.HandleMessage(context.Background(), msg))
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("%s: %v (%s)", name, err, raw)
	}
	if resp.Error != nil {
		t.Fatalf("%s: protocol error %s", name, resp.Error.Message)
	}
	var text strings.Builder
	for _, c := range resp.Result.Content {
		text.WriteString(c.Text)
	}
	return text.String(), resp.Result.IsError
}

func mustCall(t *testing.T, s *server.MCPServer, name string, args map[string]any, out any) {
	t.Helper()
	text, failed := callTool(t, s, name, args)
	if failed {
		t.Fatalf("%s(%v) failed: %s", name, args, text)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			t.Fatalf("%s: decode %q: %v", name, text, err)
		}
	}
}

func TestDriveSnapshotTools(t *testing.T) {
	s := newSnapshotMCPServer(t)
	mustCall(t, s, "drive_create", map[string]any{"name": "state", "size": "1Mi", "mount_path": "/state"}, nil)

	var snap struct {
		ID, Name, Kind string
		ExpiresAt      *string `json:"expires_at"`
	}
	mustCall(t, s, "drive_snapshot_create", map[string]any{"drive": "state", "name": "first", "expires_in": "72h"}, &snap)
	if snap.ID == "" || snap.Name != "first" || snap.Kind != "manual" || snap.ExpiresAt == nil {
		t.Fatalf("created %+v", snap)
	}

	var list []struct{ ID string }
	mustCall(t, s, "drive_snapshot_list", map[string]any{"drive": "state"}, &list)
	if len(list) != 1 || list[0].ID != snap.ID {
		t.Fatalf("list = %+v", list)
	}
	mustCall(t, s, "drive_snapshot_get", map[string]any{"id": snap.ID}, &snap)

	snap.ExpiresAt = nil
	mustCall(t, s, "drive_snapshot_expire", map[string]any{"id": snap.ID, "expires_at": "never"}, &snap)
	if snap.ExpiresAt != nil {
		t.Fatalf("expiry not cleared: %+v", snap)
	}
	if text, failed := callTool(t, s, "drive_snapshot_expire", map[string]any{"id": snap.ID, "expires_at": "soon"}); !failed {
		t.Fatalf("bad expiry accepted: %s", text)
	}

	var restored struct{ Name, MountPath string }
	mustCall(t, s, "drive_snapshot_restore", map[string]any{"id": snap.ID, "name": "state-copy"}, &restored)
	if restored.Name != "state-copy" {
		t.Fatalf("restored %+v", restored)
	}

	var rb struct {
		Drive struct{ Name string } `json:"drive"`
		Pre   struct{ Kind string } `json:"pre_rollback_snapshot"`
	}
	mustCall(t, s, "drive_snapshot_rollback", map[string]any{"id": snap.ID}, &rb)
	if rb.Drive.Name != "state" || rb.Pre.Kind != "pre-rollback" {
		t.Fatalf("rollback = %+v", rb)
	}

	var d struct {
		SnapshotSpaceBytes uint64 `json:"SnapshotSpaceBytes"`
	}
	mustCall(t, s, "drive_snapshot_space", map[string]any{"id": "state", "size": "4Mi"}, &d)
	if text, failed := callTool(t, s, "drive_snapshot_space", map[string]any{"id": "state", "size": "lots"}); !failed {
		t.Fatalf("bad size accepted: %s", text)
	}

	mustCall(t, s, "drive_snapshot_delete", map[string]any{"id": snap.ID}, nil)
	mustCall(t, s, "drive_snapshot_list", map[string]any{"deleted": true}, &list)
	if len(list) != 1 || list[0].ID != snap.ID {
		t.Fatalf("tombstones = %+v", list)
	}
}

func TestDriveScheduleTools(t *testing.T) {
	s := newSnapshotMCPServer(t)
	mustCall(t, s, "drive_create", map[string]any{"name": "state", "size": "1Mi", "mount_path": "/state"}, nil)

	type schedule struct {
		Name, Interval, Offset string
		MaxAge                 string `json:"max_age"`
		Keep                   int
		Enabled                bool
		SnapshotSpaceBytes     uint64  `json:"snapshot_space_bytes"`
		NextRunAt              *string `json:"next_run_at"`
		DriveID                string  `json:"drive_id"`
	}
	var sc schedule
	mustCall(t, s, "drive_schedule_create", map[string]any{
		"name": "daily", "drive": "state", "interval": "24h", "offset": "3h", "keep": 7, "max_age": "720h",
		"snapshot_space": "8Mi",
	}, &sc)
	if sc.Interval != "24h0m0s" || sc.Offset != "3h0m0s" || sc.Keep != 7 || sc.MaxAge != "720h0m0s" ||
		sc.SnapshotSpaceBytes != 8<<20 || !sc.Enabled || sc.NextRunAt == nil || sc.DriveID == "" {
		t.Fatalf("created %+v", sc)
	}
	if text, failed := callTool(t, s, "drive_schedule_create", map[string]any{
		"name": "bad", "all": true, "interval": "daily", "keep": 1,
	}); !failed {
		t.Fatalf("bad interval accepted: %s", text)
	}

	mustCall(t, s, "drive_schedule_update", map[string]any{"id": "daily", "keep": 14}, &sc)
	if sc.Keep != 14 || sc.Interval != "24h0m0s" || sc.DriveID == "" {
		t.Fatalf("update changed more than keep: %+v", sc)
	}
	sc = schedule{}
	mustCall(t, s, "drive_schedule_pause", map[string]any{"id": "daily"}, &sc)
	if sc.Enabled || sc.NextRunAt != nil {
		t.Fatalf("paused %+v", sc)
	}
	mustCall(t, s, "drive_schedule_resume", map[string]any{"id": "daily"}, &sc)
	if !sc.Enabled {
		t.Fatalf("resumed %+v", sc)
	}
	var list []schedule
	mustCall(t, s, "drive_schedule_list", nil, &list)
	if len(list) != 1 {
		t.Fatalf("list = %+v", list)
	}
	mustCall(t, s, "drive_schedule_get", map[string]any{"id": "daily"}, &sc)
	mustCall(t, s, "drive_schedule_delete", map[string]any{"id": "daily"}, nil)
	mustCall(t, s, "drive_schedule_list", nil, &list)
	if len(list) != 0 {
		t.Fatalf("after delete: %+v", list)
	}
}
