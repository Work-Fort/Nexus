// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// driveSnapshotScheduleResponse is a snapshot schedule.
type driveSnapshotScheduleResponse struct {
	ID                 string     `json:"id" doc:"Schedule ID"`
	Name               string     `json:"name" doc:"Schedule name"`
	DriveID            string     `json:"drive_id,omitempty" doc:"Selector: the one drive it covers"`
	Owner              string     `json:"owner,omitempty" doc:"Selector: drives with this owner"`
	Tags               []string   `json:"tags,omitempty" doc:"Selector: drives carrying one of these tags"`
	All                bool       `json:"all,omitempty" doc:"Selector: every drive"`
	Interval           string     `json:"interval" doc:"Time between runs (Go duration)"`
	Offset             string     `json:"offset" doc:"Runs fall on multiples of the interval since the Unix epoch plus this, in UTC"`
	Keep               int        `json:"keep" doc:"How many of its newest snapshots each drive keeps"`
	MaxAge             string     `json:"max_age,omitempty" doc:"Also expire its snapshots older than this, keeping each drive's newest"`
	SnapshotSpaceBytes uint64     `json:"snapshot_space_bytes" doc:"Snapshot space asked for each drive; 0 means the drive's size"`
	Enabled            bool       `json:"enabled" doc:"Whether it runs (false: paused)"`
	CreatedBy          string     `json:"created_by" doc:"Who created it"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastRunAt          *time.Time `json:"last_run_at,omitempty" doc:"When it last ran"`
	LastError          string     `json:"last_error,omitempty" doc:"What went wrong or was skipped in the last run, per drive"`
	NextRunAt          *time.Time `json:"next_run_at,omitempty" doc:"Its next run time (enabled schedules only)"`
}

func driveSnapshotScheduleToResponse(sc *domain.DriveSnapshotSchedule) driveSnapshotScheduleResponse {
	r := driveSnapshotScheduleResponse{
		ID: sc.ID, Name: sc.Name, DriveID: sc.DriveID, Owner: sc.Owner, Tags: sc.Tags, All: sc.AllDrives,
		Interval: sc.Interval.String(), Offset: sc.Offset.String(), Keep: sc.Keep,
		SnapshotSpaceBytes: sc.SnapshotSpaceBytes, Enabled: sc.Enabled, CreatedBy: sc.CreatedBy,
		CreatedAt: sc.CreatedAt, UpdatedAt: sc.UpdatedAt, LastRunAt: sc.LastRunAt, LastError: sc.LastError,
	}
	if sc.MaxAge > 0 {
		r.MaxAge = sc.MaxAge.String()
	}
	if sc.Enabled {
		next := sc.NextRunTime(time.Now())
		r.NextRunAt = &next
	}
	return r
}

type DriveSnapshotScheduleOutput struct {
	Body driveSnapshotScheduleResponse
}

type DriveSnapshotScheduleListOutput struct {
	Body []driveSnapshotScheduleResponse
}

type DriveSnapshotSchedulePathInput struct {
	ID string `path:"id" doc:"Schedule ID or name"`
}

type driveSnapshotScheduleBody struct {
	Name               *string   `json:"name,omitempty" doc:"Schedule name (required on create)"`
	Drive              *string   `json:"drive,omitempty" doc:"Selector: one drive, by name or ID"`
	Owner              *string   `json:"owner,omitempty" doc:"Selector: drives with this owner"`
	Tags               *[]string `json:"tags,omitempty" doc:"Selector: drives carrying one of these tags"`
	All                *bool     `json:"all,omitempty" doc:"Selector: every drive (needs drive:snapshot-admin without a vm_scope)"`
	Interval           *string   `json:"interval,omitempty" doc:"Time between runs, a Go duration of at least 15m (required on create)"`
	Offset             *string   `json:"offset,omitempty" doc:"Offset from multiples of the interval since the Unix epoch, UTC (e.g. interval 24h, offset 3h: daily at 03:00 UTC)"`
	Keep               *int      `json:"keep,omitempty" doc:"How many of its newest snapshots each drive keeps, 1-1000 (required on create)"`
	MaxAge             *string   `json:"max_age,omitempty" doc:"Also expire its snapshots older than this (Go duration; 0 or empty: no limit)"`
	SnapshotSpaceBytes *uint64   `json:"snapshot_space_bytes,omitempty" doc:"Snapshot space for each drive it covers; 0 means the drive's size"`
	Enabled            *bool     `json:"enabled,omitempty" doc:"false pauses it (default true)"`
}

type CreateDriveSnapshotScheduleInput struct {
	Body driveSnapshotScheduleBody
}

type UpdateDriveSnapshotScheduleInput struct {
	ID   string `path:"id" doc:"Schedule ID or name"`
	Body driveSnapshotScheduleBody
}

type DeleteDriveSnapshotScheduleInput struct {
	ID        string `path:"id" doc:"Schedule ID or name"`
	Snapshots string `query:"snapshots" enum:"keep,delete," doc:"keep (default): keep its snapshots as manual snapshots; delete: delete them"`
}

func parseScheduleDuration(field string, s *string, zeroOK bool) (*time.Duration, error) {
	if s == nil {
		return nil, nil
	}
	v := strings.TrimSpace(*s)
	if v == "" && zeroOK {
		var zero time.Duration
		return &zero, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return nil, huma.NewError(http.StatusBadRequest, fmt.Sprintf("%s %q is not a duration (for example 24h)", field, v))
	}
	return &d, nil
}

func (b driveSnapshotScheduleBody) params() (app.DriveSnapshotScheduleParams, error) {
	p := app.DriveSnapshotScheduleParams{
		Name: b.Name, Drive: b.Drive, Owner: b.Owner, Tags: b.Tags, All: b.All,
		Keep: b.Keep, SnapshotSpaceBytes: b.SnapshotSpaceBytes, Enabled: b.Enabled,
	}
	var err error
	if p.Interval, err = parseScheduleDuration("interval", b.Interval, false); err != nil {
		return p, err
	}
	if p.Offset, err = parseScheduleDuration("offset", b.Offset, true); err != nil {
		return p, err
	}
	if p.MaxAge, err = parseScheduleDuration("max_age", b.MaxAge, true); err != nil {
		return p, err
	}
	return p, nil
}

func registerDriveSnapshotScheduleRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "list-drive-snapshot-schedules",
		Method:      http.MethodGet,
		Path:        "/v1/drive-snapshot-schedules",
		Summary:     "List snapshot schedules",
		Description: "Lists the snapshot schedules that may cover drives the caller may read (drive:create, vm:launch or vm:exec).",
		Tags:        []string{"Drive snapshots"},
	}, func(ctx context.Context, _ *struct{}) (*DriveSnapshotScheduleListOutput, error) {
		scheds, err := svc.ListDriveSnapshotSchedules(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		resp := make([]driveSnapshotScheduleResponse, len(scheds))
		for i, sc := range scheds {
			resp[i] = driveSnapshotScheduleToResponse(sc)
		}
		return &DriveSnapshotScheduleListOutput{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "create-drive-snapshot-schedule",
		Method:      http.MethodPost,
		Path:        "/v1/drive-snapshot-schedules",
		Summary:     "Create a snapshot schedule",
		Description: "Creates a schedule that snapshots the drives its selector covers at fixed UTC times and expires " +
			"its snapshots by its retention. Needs drive:snapshot-admin covering every drive the selector names.",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Drive snapshots"},
	}, func(ctx context.Context, input *CreateDriveSnapshotScheduleInput) (*DriveSnapshotScheduleOutput, error) {
		p, err := input.Body.params()
		if err != nil {
			return nil, err
		}
		sc, err := svc.CreateDriveSnapshotSchedule(ctx, p)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveSnapshotScheduleOutput{Body: driveSnapshotScheduleToResponse(sc)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-drive-snapshot-schedule",
		Method:      http.MethodGet,
		Path:        "/v1/drive-snapshot-schedules/{id}",
		Summary:     "Get a snapshot schedule",
		Tags:        []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DriveSnapshotSchedulePathInput) (*DriveSnapshotScheduleOutput, error) {
		sc, err := svc.GetDriveSnapshotSchedule(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveSnapshotScheduleOutput{Body: driveSnapshotScheduleToResponse(sc)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-drive-snapshot-schedule",
		Method:      http.MethodPatch,
		Path:        "/v1/drive-snapshot-schedules/{id}",
		Summary:     "Change, pause or resume a snapshot schedule",
		Description: "Changes the given settings; any selector field replaces the whole selector. " +
			"Needs drive:snapshot-admin covering the drives of both the old and the new selector.",
		Tags: []string{"Drive snapshots"},
	}, func(ctx context.Context, input *UpdateDriveSnapshotScheduleInput) (*DriveSnapshotScheduleOutput, error) {
		p, err := input.Body.params()
		if err != nil {
			return nil, err
		}
		sc, err := svc.UpdateDriveSnapshotSchedule(ctx, input.ID, p)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveSnapshotScheduleOutput{Body: driveSnapshotScheduleToResponse(sc)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "delete-drive-snapshot-schedule",
		Method:      http.MethodDelete,
		Path:        "/v1/drive-snapshot-schedules/{id}",
		Summary:     "Delete a snapshot schedule",
		Description: "Deletes the schedule. Its snapshots are kept as manual snapshots (snapshots=keep, the default) " +
			"or deleted (snapshots=delete). Needs drive:snapshot-admin covering every drive the selector names.",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DeleteDriveSnapshotScheduleInput) (*struct{}, error) {
		if err := svc.DeleteDriveSnapshotSchedule(ctx, input.ID, input.Snapshots == "delete"); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})
}
