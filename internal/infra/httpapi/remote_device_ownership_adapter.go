// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"fmt"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// RemoteDeviceOwnershipAdapter connects the remote device manager to cluster ownership through
// a PeerOwnershipClient. It is enabled only once the replicated cutover is preparing or active,
// so legacy and standalone nodes keep registering devices locally.
type RemoteDeviceOwnershipAdapter struct {
	Client *PeerOwnershipClient
	// Cutover returns the replicated cutover state (nil: ownership off).
	Cutover func() (consensus.RemoteDeviceCutover, error)
}

var _ remotedev.Ownership = (*RemoteDeviceOwnershipAdapter)(nil)

// Enabled reports whether new registrations must be dual-written into the cluster.
func (a *RemoteDeviceOwnershipAdapter) Enabled() bool {
	if a == nil || a.Client == nil || a.Cutover == nil {
		return false
	}
	c, err := a.Cutover()
	if err != nil {
		return false
	}
	return c.State == consensus.RemoteDeviceCutoverPreparing || c.State == consensus.RemoteDeviceCutoverActive
}

func (a *RemoteDeviceOwnershipAdapter) Read(ctx context.Context, key string) (remotedev.OwnershipRow, bool, error) {
	row, ok, err := a.Client.read(ctx, key)
	if err != nil || !ok {
		return remotedev.OwnershipRow{}, ok, err
	}
	return remotedev.OwnershipRow{Active: row.Active, DeviceID: row.DeviceID, OwnerNodeID: row.OwnerNodeID, SessionID: row.SessionID, Epoch: row.RegistrationEpoch, ProjectionRevision: row.ProjectionRevision}, true, nil
}

func (a *RemoteDeviceOwnershipAdapter) Claim(ctx context.Context, req *nexusv1.ClaimRemoteDeviceOwnershipRequest) (*nexusv1.ClaimRemoteDeviceOwnershipResponse, error) {
	resp, err := a.Client.Claim(ctx, req)
	return resp, mapOwnershipErr(err)
}

func (a *RemoteDeviceOwnershipAdapter) Release(ctx context.Context, req *nexusv1.ReleaseRemoteDeviceOwnershipRequest) error {
	return mapOwnershipErr(a.Client.Release(ctx, req))
}

func (a *RemoteDeviceOwnershipAdapter) Renew(ctx context.Context, req *nexusv1.RenewRemoteDeviceOwnershipRequest) error {
	_, err := a.Client.Renew(ctx, req)
	return mapOwnershipErr(err)
}

func (a *RemoteDeviceOwnershipAdapter) SyncLeaseProjection(ctx context.Context, req *nexusv1.SyncRemoteDeviceLeaseProjectionRequest) (uint64, error) {
	rev, err := a.Client.SyncLeaseProjection(ctx, req)
	return rev, mapOwnershipErr(err)
}

// mapOwnershipErr turns typed peer errors into the manager's sentinels, keeping the cause.
func mapOwnershipErr(err error) error {
	var pe *PeerError
	if err == nil || !errors.As(err, &pe) || pe.Err == nil {
		return err
	}
	switch pe.Err.GetCode() {
	case rdpAlreadyOwned:
		return fmt.Errorf("%w: %v", remotedev.ErrAlreadyOwned, err)
	case rdpStaleEpoch:
		return fmt.Errorf("%w: %v", remotedev.ErrStaleEpoch, err)
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_PROJECTION_REVISION:
		return fmt.Errorf("%w: %v", remotedev.ErrStaleProjection, err)
	}
	return err
}

// CutoverActive reports whether the replicated cutover is active.
func (a *RemoteDeviceOwnershipAdapter) CutoverActive() bool {
	if a == nil || a.Cutover == nil {
		return false
	}
	c, err := a.Cutover()
	return err == nil && c.State == consensus.RemoteDeviceCutoverActive
}
