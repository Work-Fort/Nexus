// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
)

// DriveSnapshotSpaceInput sets a drive's snapshot space.
type DriveSnapshotSpaceInput struct {
	ID   string `path:"id" doc:"Drive ID or name"`
	Body struct {
		Bytes uint64 `json:"bytes" doc:"How much the drive's snapshots may hold beyond its size; 0 means the drive's size"`
	}
}

func registerDriveSnapshotSpaceRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "set-drive-snapshot-space",
		Method:      http.MethodPut,
		Path:        "/v1/drives/{id}/snapshot-space",
		Summary:     "Set how much a drive's snapshots may hold",
		Description: "Sets the drive's own snapshot space: the drive and all of its snapshots may hold its size " +
			"plus this much. Schedules that match the drive take precedence. When the space is full, writes to " +
			"the drive fail; no snapshot is deleted to make room. The space counts against the owner's storage " +
			"quota, and an admin's setting applies even beyond it. Needs drive:snapshot-admin.",
		Tags: []string{"Drive snapshots"},
	}, func(ctx context.Context, input *DriveSnapshotSpaceInput) (*DriveOutput, error) {
		d, err := svc.SetDriveSnapshotSpace(ctx, input.ID, input.Body.Bytes)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: driveToResponse(d)}, nil
	})
}
