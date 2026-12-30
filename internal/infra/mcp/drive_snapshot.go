// SPDX-License-Identifier: Apache-2.0
package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
)

// mcpSchedule is a snapshot schedule as the MCP tools return it, with its
// durations written as Go durations (as the HTTP API does).
type mcpSchedule struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	DriveID            string     `json:"drive_id,omitempty"`
	Owner              string     `json:"owner,omitempty"`
	Tags               []string   `json:"tags,omitempty"`
	All                bool       `json:"all,omitempty"`
	Interval           string     `json:"interval"`
	Offset             string     `json:"offset"`
	Keep               int        `json:"keep"`
	MaxAge             string     `json:"max_age,omitempty"`
	SnapshotSpaceBytes uint64     `json:"snapshot_space_bytes"`
	Enabled            bool       `json:"enabled"`
	CreatedBy          string     `json:"created_by"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastRunAt          *time.Time `json:"last_run_at,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	NextRunAt          *time.Time `json:"next_run_at,omitempty"`
}

func toMCPSchedule(sc *domain.DriveSnapshotSchedule) mcpSchedule {
	out := mcpSchedule{
		ID: sc.ID, Name: sc.Name, DriveID: sc.DriveID, Owner: sc.Owner, Tags: sc.Tags, All: sc.AllDrives,
		Interval: sc.Interval.String(), Offset: sc.Offset.String(), Keep: sc.Keep,
		SnapshotSpaceBytes: sc.SnapshotSpaceBytes, Enabled: sc.Enabled, CreatedBy: sc.CreatedBy,
		CreatedAt: sc.CreatedAt, UpdatedAt: sc.UpdatedAt, LastRunAt: sc.LastRunAt, LastError: sc.LastError,
	}
	if sc.MaxAge > 0 {
		out.MaxAge = sc.MaxAge.String()
	}
	if sc.Enabled {
		next := sc.NextRunTime(time.Now())
		out.NextRunAt = &next
	}
	return out
}

// hasArg reports whether the call names key with a non-null value.
func hasArg(req mcp.CallToolRequest, key string) bool {
	v, ok := req.GetArguments()[key]
	return ok && v != nil
}

// parseSnapshotSpace reads a size such as 10Gi or 20G; "0" is the drive's
// size.
func parseSnapshotSpace(s string) (uint64, error) {
	if strings.TrimSpace(s) == "0" {
		return 0, nil
	}
	b, err := bytesize.Parse(s)
	if err != nil {
		return 0, fmt.Errorf("snapshot space %q: want a size such as 10Gi or 20G, or 0 for the drive's size: %w", s, domain.ErrValidation)
	}
	return b, nil
}

// scheduleDuration reads an optional duration argument; "" reads as zero
// when zeroOK.
func scheduleDuration(req mcp.CallToolRequest, key string, zeroOK bool) (*time.Duration, error) {
	if !hasArg(req, key) {
		return nil, nil
	}
	v := strings.TrimSpace(mcp.ParseString(req, key, ""))
	if v == "" && zeroOK {
		var zero time.Duration
		return &zero, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return nil, fmt.Errorf("%s %q is not a duration (for example 24h): %w", key, v, domain.ErrValidation)
	}
	return &d, nil
}

// scheduleParams reads the schedule settings a call names; absent ones stay
// nil, so an update leaves them as they are.
func scheduleParams(req mcp.CallToolRequest) (app.DriveSnapshotScheduleParams, error) {
	var p app.DriveSnapshotScheduleParams
	str := func(key string) *string {
		if !hasArg(req, key) {
			return nil
		}
		v := mcp.ParseString(req, key, "")
		return &v
	}
	p.Name, p.Drive, p.Owner = str("name"), str("drive"), str("owner")
	if hasArg(req, "tags") {
		tags := req.GetStringSlice("tags", nil)
		p.Tags = &tags
	}
	if hasArg(req, "all") {
		all := mcp.ParseBoolean(req, "all", false)
		p.All = &all
	}
	if hasArg(req, "enabled") {
		enabled := mcp.ParseBoolean(req, "enabled", true)
		p.Enabled = &enabled
	}
	p.Keep = optionalInt(req, "keep")
	var err error
	if p.Interval, err = scheduleDuration(req, "interval", false); err != nil {
		return p, err
	}
	if p.Offset, err = scheduleDuration(req, "offset", true); err != nil {
		return p, err
	}
	if p.MaxAge, err = scheduleDuration(req, "max_age", true); err != nil {
		return p, err
	}
	if hasArg(req, "snapshot_space") {
		b, err := parseSnapshotSpace(mcp.ParseString(req, "snapshot_space", ""))
		if err != nil {
			return p, err
		}
		p.SnapshotSpaceBytes = &b
	}
	return p, nil
}

// scheduleOptions are the schedule settings create and update share.
func scheduleOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithString("drive", mcp.Description("Selector: one drive, by name or ID")),
		mcp.WithString("owner", mcp.Description("Selector: drives with this owner")),
		mcp.WithArray("tags", mcp.WithStringItems(), mcp.Description("Selector: drives carrying one of these tags")),
		mcp.WithBoolean("all", mcp.Description("Selector: every drive (needs an unscoped drive:snapshot-admin rule)")),
		mcp.WithString("interval", mcp.Description("Time between runs, a Go duration of at least 15m (e.g. 24h)")),
		mcp.WithString("offset", mcp.Description("Offset from multiples of the interval since the Unix epoch, UTC (interval 24h, offset 3h: daily at 03:00 UTC)")),
		mcp.WithNumber("keep", mcp.Description("How many of its newest snapshots each drive keeps, 1-1000")),
		mcp.WithString("max_age", mcp.Description("Also expire its snapshots older than this, keeping each drive's newest (Go duration; empty: no limit)")),
		mcp.WithString("snapshot_space", mcp.Description("Snapshot space for each drive it covers (e.g. 10Gi; 0: the drive's size)")),
		mcp.WithBoolean("enabled", mcp.Description("false pauses it (default true)")),
	}
}

// registerDriveSnapshotTools registers the drive_snapshot_* and
// drive_schedule_* tools.
func registerDriveSnapshotTools(s *server.MCPServer, svc *app.VMService) {
	s.AddTool(mcp.NewTool("drive_snapshot_list",
		mcp.WithDescription("List the drive snapshots you may read, newest first, also those of deleted drives. "+
			"Usage: drive_snapshot_list(drive: \"data\")"),
		mcp.WithString("drive", mcp.Description("Only this drive's snapshots: a drive's name or ID, also a deleted drive's")),
		mcp.WithBoolean("deleted", mcp.Description("List deleted snapshots' records (tombstones) instead")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		snaps, err := svc.ListDriveSnapshots(ctx, mcp.ParseString(req, "drive", ""), mcp.ParseBoolean(req, "deleted", false))
		if err != nil {
			return errResult(err)
		}
		if snaps == nil {
			snaps = []*domain.DriveSnapshot{}
		}
		return jsonResult(snaps)
	})

	s.AddTool(mcp.NewTool("drive_snapshot_get",
		mcp.WithDescription("Get a drive snapshot by ID. Usage: drive_snapshot_get(id: \"...\")"),
		mcp.WithString("id", mcp.Description("Drive snapshot ID"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		snap, err := svc.GetDriveSnapshot(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(snap)
	})

	s.AddTool(mcp.NewTool("drive_snapshot_create",
		mcp.WithDescription("Take a read-only, crash-consistent snapshot of a drive, also while a running VM writes to it. "+
			"The snapshot outlives the drive; only drive:snapshot-admin can delete it. "+
			"Usage: drive_snapshot_create(drive: \"data\", name: \"before-upgrade\", expires_in: \"72h\")"),
		mcp.WithString("drive", mcp.Description("Drive name or ID"), mcp.Required()),
		mcp.WithString("name", mcp.Description("Snapshot name (default manual-<yymmdd-hhmmss>)")),
		mcp.WithString("expires_in", mcp.Description("Let retention remove it this long after it is taken (Go duration); default never")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		drive, errRes := requireString(req, "drive")
		if errRes != nil {
			return errRes, nil
		}
		var expiresIn time.Duration
		if v := strings.TrimSpace(mcp.ParseString(req, "expires_in", "")); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return mcp.NewToolResultErrorf("expires_in %q is not a positive duration", v), nil
			}
			expiresIn = d
		}
		snap, err := svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{
			DriveRef: drive, Name: mcp.ParseString(req, "name", ""), ExpiresIn: expiresIn,
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(snap)
	})

	s.AddTool(mcp.NewTool("drive_snapshot_restore",
		mcp.WithDescription("Make a new writable drive from a snapshot, also when its drive was deleted. "+
			"Usage: drive_snapshot_restore(id: \"...\", name: \"data-restored\")"),
		mcp.WithString("id", mcp.Description("Drive snapshot ID"), mcp.Required()),
		mcp.WithString("name", mcp.Description("Name of the new drive"), mcp.Required()),
		mcp.WithString("mount_path", mcp.Description("Mount path of the new drive; defaults to the source drive's, required once that drive was deleted")),
		mcp.WithString("owner", mcp.Description("Owner of the new drive, as for a new drive")),
		mcp.WithArray("tags", mcp.WithStringItems(), mcp.Description("Tags of the new drive")),
		mcp.WithBoolean("allow_full_copy", mcp.Description("Copy all of the snapshot's data when a copy-on-write clone would share data with its snapshot group, instead of failing (default false)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		d, err := svc.RestoreDriveSnapshot(ctx, app.RestoreDriveSnapshotParams{
			SnapshotID: id, Name: name, MountPath: mcp.ParseString(req, "mount_path", ""),
			Owner: mcp.ParseString(req, "owner", ""), Tags: req.GetStringSlice("tags", nil),
			AllowFullCopy: mcp.ParseBoolean(req, "allow_full_copy", false),
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(d))
	})

	s.AddTool(mcp.NewTool("drive_snapshot_rollback",
		mcp.WithDescription("Roll a drive back to one of its snapshots. Every VM it is attached to must be stopped. "+
			"A pre-rollback snapshot of the current data is taken first and newer snapshots stay, so nothing is lost. "+
			"Usage: drive_snapshot_rollback(id: \"...\")"),
		mcp.WithString("id", mcp.Description("Drive snapshot ID"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		d, pre, err := svc.RollbackDriveSnapshot(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(map[string]any{"drive": toMCPDrive(d), "pre_rollback_snapshot": pre})
	})

	s.AddTool(mcp.NewTool("drive_snapshot_expire",
		mcp.WithDescription("Change when retention may remove a drive snapshot. Needs drive:snapshot-admin. "+
			"Usage: drive_snapshot_expire(id: \"...\", expires_at: \"2027-01-31T00:00:00Z\") or expires_at: \"never\""),
		mcp.WithString("id", mcp.Description("Drive snapshot ID"), mcp.Required()),
		mcp.WithString("expires_at", mcp.Description("RFC 3339 time, or \"never\""), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		v, errRes := requireString(req, "expires_at")
		if errRes != nil {
			return errRes, nil
		}
		var at *time.Time
		if v = strings.TrimSpace(v); v != "never" {
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				return mcp.NewToolResultErrorf("expires_at %q is neither an RFC 3339 time nor \"never\"", v), nil
			}
			at = &t
		}
		snap, err := svc.SetDriveSnapshotExpiry(ctx, id, at)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(snap)
	})

	s.AddTool(mcp.NewTool("drive_snapshot_delete",
		mcp.WithDescription("Delete a drive snapshot's data; its record stays for 90 days. Needs drive:snapshot-admin. "+
			"Usage: drive_snapshot_delete(id: \"...\")"),
		mcp.WithString("id", mcp.Description("Drive snapshot ID"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteDriveSnapshot(ctx, id); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("deleted"), nil
	})

	s.AddTool(mcp.NewTool("drive_snapshot_space",
		mcp.WithDescription("Set how much a drive's snapshots may hold beyond its size. Schedules matching the drive take "+
			"precedence. When the space is full, writes to the drive fail; no snapshot is deleted to make room. "+
			"Needs drive:snapshot-admin. Usage: drive_snapshot_space(id: \"data\", size: \"10Gi\")"),
		mcp.WithString("id", mcp.Description("Drive name or ID"), mcp.Required()),
		mcp.WithString("size", mcp.Description("Snapshot space (e.g. 10Gi, 20G; 0: the drive's size)"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		size, errRes := requireString(req, "size")
		if errRes != nil {
			return errRes, nil
		}
		b, err := parseSnapshotSpace(size)
		if err != nil {
			return errResult(err)
		}
		d, err := svc.SetDriveSnapshotSpace(ctx, id, b)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(d))
	})

	registerDriveScheduleTools(s, svc)
}

func registerDriveScheduleTools(s *server.MCPServer, svc *app.VMService) {
	s.AddTool(mcp.NewTool("drive_schedule_list",
		mcp.WithDescription("List the snapshot schedules that may cover drives you may read"),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		scheds, err := svc.ListDriveSnapshotSchedules(ctx)
		if err != nil {
			return errResult(err)
		}
		out := make([]mcpSchedule, len(scheds))
		for i, sc := range scheds {
			out[i] = toMCPSchedule(sc)
		}
		return jsonResult(out)
	})

	s.AddTool(mcp.NewTool("drive_schedule_get",
		mcp.WithDescription("Get a snapshot schedule by name or ID. Usage: drive_schedule_get(id: \"nightly\")"),
		mcp.WithString("id", mcp.Description("Schedule name or ID"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		sc, err := svc.GetDriveSnapshotSchedule(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPSchedule(sc))
	})

	createOpts := append([]mcp.ToolOption{
		mcp.WithDescription("Create a snapshot schedule: it snapshots the drives its selector covers at fixed UTC times and " +
			"expires its snapshots by its retention. Needs drive:snapshot-admin covering every drive the selector names. " +
			"Usage: drive_schedule_create(name: \"agent-state\", tags: [\"agent-state\"], interval: \"1h\", keep: 48, max_age: \"168h\")"),
		mcp.WithString("name", mcp.Description("Schedule name"), mcp.Required()),
	}, scheduleOptions()...)
	s.AddTool(mcp.NewTool("drive_schedule_create", createOpts...),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			p, err := scheduleParams(req)
			if err != nil {
				return errResult(err)
			}
			sc, err := svc.CreateDriveSnapshotSchedule(ctx, p)
			if err != nil {
				return errResult(err)
			}
			return jsonResult(toMCPSchedule(sc))
		})

	updateOpts := append([]mcp.ToolOption{
		mcp.WithDescription("Change a snapshot schedule's given settings; any selector field replaces the whole selector. " +
			"Needs drive:snapshot-admin covering the drives of both the old and the new selector. " +
			"Usage: drive_schedule_update(id: \"nightly\", keep: 14)"),
		mcp.WithString("id", mcp.Description("Schedule name or ID"), mcp.Required()),
		mcp.WithString("name", mcp.Description("New schedule name")),
	}, scheduleOptions()...)
	s.AddTool(mcp.NewTool("drive_schedule_update", updateOpts...),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			id, errRes := requireString(req, "id")
			if errRes != nil {
				return errRes, nil
			}
			p, err := scheduleParams(req)
			if err != nil {
				return errResult(err)
			}
			sc, err := svc.UpdateDriveSnapshotSchedule(ctx, id, p)
			if err != nil {
				return errResult(err)
			}
			return jsonResult(toMCPSchedule(sc))
		})

	for _, t := range []struct {
		name, desc string
		enabled    bool
	}{
		{"drive_schedule_pause", "Pause a snapshot schedule. Needs drive:snapshot-admin. Usage: drive_schedule_pause(id: \"nightly\")", false},
		{"drive_schedule_resume", "Resume a paused snapshot schedule. Needs drive:snapshot-admin. Usage: drive_schedule_resume(id: \"nightly\")", true},
	} {
		enabled := t.enabled
		s.AddTool(mcp.NewTool(t.name,
			mcp.WithDescription(t.desc),
			mcp.WithString("id", mcp.Description("Schedule name or ID"), mcp.Required()),
		), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			id, errRes := requireString(req, "id")
			if errRes != nil {
				return errRes, nil
			}
			sc, err := svc.UpdateDriveSnapshotSchedule(ctx, id, app.DriveSnapshotScheduleParams{Enabled: &enabled})
			if err != nil {
				return errResult(err)
			}
			return jsonResult(toMCPSchedule(sc))
		})
	}

	s.AddTool(mcp.NewTool("drive_schedule_delete",
		mcp.WithDescription("Delete a snapshot schedule. Its snapshots are kept as manual snapshots unless delete_snapshots is true. "+
			"Needs drive:snapshot-admin. Usage: drive_schedule_delete(id: \"nightly\")"),
		mcp.WithString("id", mcp.Description("Schedule name or ID"), mcp.Required()),
		mcp.WithBoolean("delete_snapshots", mcp.Description("Delete the schedule's snapshots too (default false: keep them as manual snapshots)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteDriveSnapshotSchedule(ctx, id, mcp.ParseBoolean(req, "delete_snapshots", false)); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("deleted"), nil
	})
}
