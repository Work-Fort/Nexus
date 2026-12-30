// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// DriveSnapshot is a read-only snapshot of one drive. It outlives the drive:
// a deleted drive's snapshots keep its recorded name, owner and tags.
type DriveSnapshot struct {
	ID           string   `json:"id"`
	DriveID      string   `json:"drive_id"`
	DriveName    string   `json:"drive_name"`
	DriveDeleted bool     `json:"drive_deleted,omitempty"`
	NodeID       string   `json:"node_id,omitempty"`
	Owner        string   `json:"owner,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	SizeBytes    uint64   `json:"size_bytes"`
	Name         string   `json:"name"`
	// Kind is manual, scheduled, pre-rollback, pre-offload or pre-delete.
	Kind       string    `json:"kind"`
	ScheduleID string    `json:"schedule_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
	// ExpiresAt is when retention may remove the snapshot; nil means never.
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	ExclusiveBytes uint64     `json:"exclusive_bytes"`
	// DeletedAt, DeletedBy and DeleteReason are set on tombstones.
	DeletedAt    *time.Time `json:"deleted_at,omitempty"`
	DeletedBy    string     `json:"deleted_by,omitempty"`
	DeleteReason string     `json:"delete_reason,omitempty"`
}

// CreateDriveSnapshotParams holds parameters for taking a manual drive
// snapshot.
type CreateDriveSnapshotParams struct {
	Drive string `json:"drive"`
	// Name defaults to manual-<yymmdd-hhmmss>.
	Name string `json:"name,omitempty"`
	// ExpiresIn lets retention remove the snapshot this long after it is
	// taken (a Go duration such as "72h"); empty means never.
	ExpiresIn string `json:"expires_in,omitempty"`
}

// RestoreDriveSnapshotParams holds parameters for restoring a snapshot as a
// new drive.
type RestoreDriveSnapshotParams struct {
	Name string `json:"name"`
	// MountPath defaults to the source drive's; it is required once that
	// drive was deleted.
	MountPath string   `json:"mount_path,omitempty"`
	Owner     string   `json:"owner,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	// AllowFullCopy copies all of the snapshot's data when a copy-on-write
	// clone would share data with its snapshot group; without it such a
	// restore fails with 409.
	AllowFullCopy bool `json:"allow_full_copy,omitempty"`
}

// RollbackDriveSnapshotResult is a rolled back drive and the snapshot of the
// data it held before.
type RollbackDriveSnapshotResult struct {
	Drive               Drive         `json:"drive"`
	PreRollbackSnapshot DriveSnapshot `json:"pre_rollback_snapshot"`
}

// ListDriveSnapshots lists the drive snapshots the caller may read, newest
// first. drive, when set, narrows the list to one drive (name or ID, also a
// deleted drive's). deleted lists tombstones instead.
func (c *Client) ListDriveSnapshots(ctx context.Context, drive string, deleted bool) ([]DriveSnapshot, error) {
	q := url.Values{}
	if drive != "" {
		q.Set("drive", drive)
	}
	if deleted {
		q.Set("deleted", "true")
	}
	path := "/v1/drive-snapshots"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	out, err := decodeJSON[[]DriveSnapshot](resp)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// CreateDriveSnapshot takes a manual snapshot of a drive.
func (c *Client) CreateDriveSnapshot(ctx context.Context, params CreateDriveSnapshotParams) (*DriveSnapshot, error) {
	resp, err := c.post(ctx, "/v1/drive-snapshots", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[DriveSnapshot](resp)
}

// GetDriveSnapshot returns one drive snapshot by ID.
func (c *Client) GetDriveSnapshot(ctx context.Context, id string) (*DriveSnapshot, error) {
	resp, err := c.get(ctx, "/v1/drive-snapshots/"+url.PathEscape(id))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[DriveSnapshot](resp)
}

// RestoreDriveSnapshot makes a new drive from a snapshot.
func (c *Client) RestoreDriveSnapshot(ctx context.Context, id string, params RestoreDriveSnapshotParams) (*Drive, error) {
	resp, err := c.post(ctx, "/v1/drive-snapshots/"+url.PathEscape(id)+"/restore", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// RollbackDriveSnapshot rolls the snapshot's drive back to it. A
// pre-rollback snapshot of the current data is taken first.
func (c *Client) RollbackDriveSnapshot(ctx context.Context, id string) (*RollbackDriveSnapshotResult, error) {
	resp, err := c.post(ctx, "/v1/drive-snapshots/"+url.PathEscape(id)+"/rollback", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[RollbackDriveSnapshotResult](resp)
}

// SetDriveSnapshotExpiry sets when retention may remove a snapshot; nil
// means never. Needs drive:snapshot-admin.
func (c *Client) SetDriveSnapshotExpiry(ctx context.Context, id string, expiresAt *time.Time) (*DriveSnapshot, error) {
	v := "never"
	if expiresAt != nil {
		v = expiresAt.UTC().Format(time.RFC3339)
	}
	resp, err := c.patch(ctx, "/v1/drive-snapshots/"+url.PathEscape(id), map[string]string{"expires_at": v})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[DriveSnapshot](resp)
}

// DeleteDriveSnapshot deletes a snapshot; its record stays as a tombstone.
// Needs drive:snapshot-admin.
func (c *Client) DeleteDriveSnapshot(ctx context.Context, id string) error {
	resp, err := c.del(ctx, "/v1/drive-snapshots/"+url.PathEscape(id))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}

// DriveSnapshotSchedule snapshots the drives its selector covers at fixed
// UTC times and expires its snapshots by its retention.
type DriveSnapshotSchedule struct {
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

// DriveSnapshotScheduleParams creates or changes a schedule. Nil fields are
// left as they are on update. Setting any selector field (Drive, Owner, Tags,
// All) replaces the whole selector.
type DriveSnapshotScheduleParams struct {
	Name               *string   `json:"name,omitempty"`
	Drive              *string   `json:"drive,omitempty"`
	Owner              *string   `json:"owner,omitempty"`
	Tags               *[]string `json:"tags,omitempty"`
	All                *bool     `json:"all,omitempty"`
	Interval           *string   `json:"interval,omitempty"`
	Offset             *string   `json:"offset,omitempty"`
	Keep               *int      `json:"keep,omitempty"`
	MaxAge             *string   `json:"max_age,omitempty"`
	SnapshotSpaceBytes *uint64   `json:"snapshot_space_bytes,omitempty"`
	Enabled            *bool     `json:"enabled,omitempty"`
}

// ListDriveSnapshotSchedules lists the schedules that may cover drives the
// caller may read.
func (c *Client) ListDriveSnapshotSchedules(ctx context.Context) ([]DriveSnapshotSchedule, error) {
	resp, err := c.get(ctx, "/v1/drive-snapshot-schedules")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	out, err := decodeJSON[[]DriveSnapshotSchedule](resp)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// GetDriveSnapshotSchedule returns a schedule by ID or name.
func (c *Client) GetDriveSnapshotSchedule(ctx context.Context, ref string) (*DriveSnapshotSchedule, error) {
	resp, err := c.get(ctx, "/v1/drive-snapshot-schedules/"+url.PathEscape(ref))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[DriveSnapshotSchedule](resp)
}

// CreateDriveSnapshotSchedule creates a schedule. Needs drive:snapshot-admin.
func (c *Client) CreateDriveSnapshotSchedule(ctx context.Context, params DriveSnapshotScheduleParams) (*DriveSnapshotSchedule, error) {
	resp, err := c.post(ctx, "/v1/drive-snapshot-schedules", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[DriveSnapshotSchedule](resp)
}

// UpdateDriveSnapshotSchedule changes, pauses or resumes a schedule. Needs
// drive:snapshot-admin.
func (c *Client) UpdateDriveSnapshotSchedule(ctx context.Context, ref string, params DriveSnapshotScheduleParams) (*DriveSnapshotSchedule, error) {
	resp, err := c.patch(ctx, "/v1/drive-snapshot-schedules/"+url.PathEscape(ref), params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[DriveSnapshotSchedule](resp)
}

// DeleteDriveSnapshotSchedule deletes a schedule. Its snapshots are kept as
// manual snapshots unless deleteSnapshots is set. Needs drive:snapshot-admin.
func (c *Client) DeleteDriveSnapshotSchedule(ctx context.Context, ref string, deleteSnapshots bool) error {
	mode := "keep"
	if deleteSnapshots {
		mode = "delete"
	}
	resp, err := c.del(ctx, "/v1/drive-snapshot-schedules/"+url.PathEscape(ref)+"?snapshots="+mode)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}

// SetDriveSnapshotSpace sets how much a drive's snapshots may hold beyond
// its size; 0 means the drive's size. Needs drive:snapshot-admin.
func (c *Client) SetDriveSnapshotSpace(ctx context.Context, ref string, bytes uint64) (*Drive, error) {
	resp, err := c.put(ctx, "/v1/drives/"+url.PathEscape(ref)+"/snapshot-space", map[string]uint64{"bytes": bytes})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}
