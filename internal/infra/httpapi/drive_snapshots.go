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

// driveSnapshotResponse is a drive snapshot: a read-only snapshot of one
// drive that outlives the drive.
type driveSnapshotResponse struct {
	ID             string     `json:"id" doc:"Snapshot ID"`
	DriveID        string     `json:"drive_id" doc:"ID of the drive it was taken of"`
	DriveName      string     `json:"drive_name" doc:"Name of the drive (as it was when the drive was deleted)"`
	DriveDeleted   bool       `json:"drive_deleted,omitempty" doc:"The drive no longer exists; the snapshot keeps its recorded owner and tags"`
	NodeID         string     `json:"node_id,omitempty" doc:"Node the snapshot lives on"`
	Owner          string     `json:"owner,omitempty" doc:"Recorded owner of the drive"`
	Tags           []string   `json:"tags,omitempty" doc:"Recorded tags of the drive"`
	SizeBytes      uint64     `json:"size_bytes" doc:"Size of the drive when the snapshot was taken"`
	Name           string     `json:"name" doc:"Snapshot name, unique among the drive's live snapshots"`
	Kind           string     `json:"kind" doc:"manual, scheduled, pre-rollback, pre-offload or pre-delete"`
	ScheduleID     string     `json:"schedule_id,omitempty" doc:"Schedule that took it"`
	CreatedAt      time.Time  `json:"created_at" doc:"When it was taken"`
	CreatedBy      string     `json:"created_by" doc:"Who took it"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty" doc:"When retention may remove it; absent: never"`
	ExclusiveBytes uint64     `json:"exclusive_bytes" doc:"Measured bytes only this snapshot holds (information only)"`
	DeletedAt      *time.Time `json:"deleted_at,omitempty" doc:"Set on a deleted snapshot's record (tombstone)"`
	DeletedBy      string     `json:"deleted_by,omitempty" doc:"Who deleted it"`
	DeleteReason   string     `json:"delete_reason,omitempty" doc:"admin, retention or schedule-deleted"`
}

func driveSnapshotToResponse(s *domain.DriveSnapshot) driveSnapshotResponse {
	return driveSnapshotResponse{
		ID: s.ID, DriveID: s.DriveID, DriveName: s.DriveName, DriveDeleted: s.DriveDeleted,
		NodeID: s.NodeID, Owner: s.Owner, Tags: s.Tags, SizeBytes: s.SizeBytes,
		Name: s.Name, Kind: string(s.Kind), ScheduleID: s.ScheduleID,
		CreatedAt: s.CreatedAt, CreatedBy: s.CreatedBy, ExpiresAt: s.ExpiresAt,
		ExclusiveBytes: s.ExclusiveBytes, DeletedAt: s.DeletedAt, DeletedBy: s.DeletedBy,
		DeleteReason: string(s.DeleteReason),
	}
}

type DriveSnapshotOutput struct {
	Body driveSnapshotResponse
}

type DriveSnapshotListOutput struct {
	Body []driveSnapshotResponse
}

type DriveSnapshotListInput struct {
	Drive   string `query:"drive" doc:"Only this drive's snapshots: a drive's name or ID, also a deleted drive's"`
	Deleted bool   `query:"deleted" doc:"List deleted snapshots (tombstones) instead"`
}

type DriveSnapshotPathInput struct {
	ID string `path:"id" doc:"Drive snapshot ID"`
}

type CreateDriveSnapshotInput struct {
	Body struct {
		Drive     string `json:"drive" doc:"Drive name or ID"`
		Name      string `json:"name,omitempty" doc:"Snapshot name (default manual-<yymmdd-hhmmss>)"`
		ExpiresIn string `json:"expires_in,omitempty" doc:"Let retention remove the snapshot this long after it is taken (Go duration, e.g. 72h); default never"`
	}
}

type RestoreDriveSnapshotInput struct {
	ID   string `path:"id" doc:"Drive snapshot ID"`
	Body struct {
		Name      string   `json:"name" doc:"Name of the new drive"`
		MountPath string   `json:"mount_path,omitempty" doc:"Mount path of the new drive; defaults to the source drive's, required once that drive was deleted"`
		Owner     string   `json:"owner,omitempty" doc:"Owner of the new drive, as for a new drive"`
		Tags      []string `json:"tags,omitempty" doc:"Tags of the new drive"`
		// AllowFullCopy: see app.RestoreDriveSnapshotParams.
		AllowFullCopy bool `json:"allow_full_copy,omitempty" doc:"Copy all of the snapshot's data into the new drive when a copy-on-write clone would share data with the snapshot group, instead of failing with 409 (default false)"`
	}
}

// rollbackDriveSnapshotResponse is a rolled back drive and the snapshot of
// the data it held before.
type rollbackDriveSnapshotResponse struct {
	Drive               driveResponse         `json:"drive" doc:"The rolled back drive"`
	PreRollbackSnapshot driveSnapshotResponse `json:"pre_rollback_snapshot" doc:"Snapshot of the drive's data before the rollback"`
}

type RollbackDriveSnapshotOutput struct {
	Body rollbackDriveSnapshotResponse
}

type UpdateDriveSnapshotInput struct {
	ID   string `path:"id" doc:"Drive snapshot ID"`
	Body struct {
		ExpiresAt string `json:"expires_at" doc:"RFC 3339 time after which retention may remove the snapshot, or \"never\""`
	}
}

func registerDriveSnapshotRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "list-drive-snapshots",
		Method:      http.MethodGet,
		Path:        "/v1/drive-snapshots",
		Summary:     "List drive snapshots",
		Description: "Lists the drive snapshots whose drive the caller may read (drive:create, vm:launch or vm:exec), " +
			"newest first. Snapshots of deleted drives are included and authorized by their recorded owner and tags.",
		Tags: []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DriveSnapshotListInput) (*DriveSnapshotListOutput, error) {
		snaps, err := svc.ListDriveSnapshots(ctx, input.Drive, input.Deleted)
		if err != nil {
			return nil, mapDomainError(err)
		}
		resp := make([]driveSnapshotResponse, len(snaps))
		for i, s := range snaps {
			resp[i] = driveSnapshotToResponse(s)
		}
		return &DriveSnapshotListOutput{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "create-drive-snapshot",
		Method:      http.MethodPost,
		Path:        "/v1/drive-snapshots",
		Summary:     "Take a drive snapshot",
		Description: "Takes a read-only, crash-consistent snapshot of a drive, also while it is attached writable " +
			"to a running VM. The snapshot outlives the drive. Only drive:snapshot-admin can delete it.",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Drive snapshots"},
	}, func(ctx context.Context, input *CreateDriveSnapshotInput) (*DriveSnapshotOutput, error) {
		var expiresIn time.Duration
		if s := strings.TrimSpace(input.Body.ExpiresIn); s != "" {
			d, err := time.ParseDuration(s)
			if err != nil || d <= 0 {
				return nil, huma.NewError(http.StatusBadRequest, fmt.Sprintf("expires_in %q is not a positive duration", s))
			}
			expiresIn = d
		}
		snap, err := svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{
			DriveRef: input.Body.Drive, Name: input.Body.Name, ExpiresIn: expiresIn,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveSnapshotOutput{Body: driveSnapshotToResponse(snap)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-drive-snapshot",
		Method:      http.MethodGet,
		Path:        "/v1/drive-snapshots/{id}",
		Summary:     "Get a drive snapshot",
		Tags:        []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DriveSnapshotPathInput) (*DriveSnapshotOutput, error) {
		snap, err := svc.GetDriveSnapshot(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveSnapshotOutput{Body: driveSnapshotToResponse(snap)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "restore-drive-snapshot",
		Method:      http.MethodPost,
		Path:        "/v1/drive-snapshots/{id}/restore",
		Summary:     "Restore a drive snapshot as a new drive",
		Description: "Makes a new writable drive from the snapshot, also when its drive was deleted. " +
			"Needs drive:create on the source drive; the new drive is checked like any new drive.",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Drive snapshots"},
	}, func(ctx context.Context, input *RestoreDriveSnapshotInput) (*DriveOutput, error) {
		d, err := svc.RestoreDriveSnapshot(ctx, app.RestoreDriveSnapshotParams{
			SnapshotID: input.ID, Name: input.Body.Name, MountPath: input.Body.MountPath,
			Owner: input.Body.Owner, Tags: input.Body.Tags, AllowFullCopy: input.Body.AllowFullCopy,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "rollback-drive-snapshot",
		Method:      http.MethodPost,
		Path:        "/v1/drive-snapshots/{id}/rollback",
		Summary:     "Roll a drive back to one of its snapshots",
		Description: "Replaces the drive's data with the snapshot's. The drive must exist, and every VM it is " +
			"attached to must be stopped; they are locked meanwhile. A cold drive is staged back first. " +
			"A pre-rollback snapshot of the current data is taken first, and newer snapshots stay. " +
			"Needs drive:create on the drive and vm:launch on every VM it is attached to.",
		Tags: []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DriveSnapshotPathInput) (*RollbackDriveSnapshotOutput, error) {
		d, pre, err := svc.RollbackDriveSnapshot(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &RollbackDriveSnapshotOutput{Body: rollbackDriveSnapshotResponse{
			Drive: driveToResponse(d), PreRollbackSnapshot: driveSnapshotToResponse(pre),
		}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-drive-snapshot",
		Method:      http.MethodPatch,
		Path:        "/v1/drive-snapshots/{id}",
		Summary:     "Change a drive snapshot's expiry",
		Description: "Sets when retention may remove the snapshot, or \"never\". Needs drive:snapshot-admin.",
		Tags:        []string{"Drive snapshots"},
	}, func(ctx context.Context, input *UpdateDriveSnapshotInput) (*DriveSnapshotOutput, error) {
		var expiresAt *time.Time
		if s := strings.TrimSpace(input.Body.ExpiresAt); s != "" && s != "never" {
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return nil, huma.NewError(http.StatusBadRequest, fmt.Sprintf("expires_at %q is neither an RFC 3339 time nor \"never\"", s))
			}
			expiresAt = &t
		}
		snap, err := svc.SetDriveSnapshotExpiry(ctx, input.ID, expiresAt)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveSnapshotOutput{Body: driveSnapshotToResponse(snap)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-drive-snapshot",
		Method:        http.MethodDelete,
		Path:          "/v1/drive-snapshots/{id}",
		Summary:       "Delete a drive snapshot",
		Description:   "Deletes the snapshot's data and keeps its record as a tombstone for 90 days. Needs drive:snapshot-admin.",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DriveSnapshotPathInput) (*struct{}, error) {
		if err := svc.DeleteDriveSnapshot(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})
}
