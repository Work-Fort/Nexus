// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// ClusterRemoteDeviceCandidates lists the devices matching sel that other
// nodes own, from the replicated ownership after a linearizable read, with
// zero peer RPCs. Before the cutover, or when peers cannot read the
// ownership, it lists none, so cross-node attach stays off. A failed read
// (quorum loss) is an error: attach fails closed. An empty sel lists every
// device.
func ClusterRemoteDeviceCandidates(ctx context.Context, peers RemoteDevicePeers, sel domain.RemoteDeviceSelector) ([]remotedev.CrossNodeCandidate, error) {
	if peers == nil {
		return nil, nil
	}
	dir, ok := peers.(RemoteDeviceOwnerDirectory)
	if !ok {
		return nil, nil
	}
	rows, active, err := dir.ActiveRemoteDeviceRows(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errOwnerUnavailable, err)
	}
	if !active {
		return nil, nil
	}
	self := peers.SelfID()
	now := time.Now().UnixMilli()
	var out []remotedev.CrossNodeCandidate
	for _, r := range rows {
		if !r.LiveAt(now) || r.OwnerNodeID == "" || r.OwnerNodeID == self {
			continue
		}
		if (sel.Kind != "" && r.Kind != sel.Kind) || (sel.Owner != "" && r.DeviceOwner != sel.Owner) || (sel.Serial != "" && r.Serial != sel.Serial) {
			continue
		}
		leased := len(r.Lease) > 0 && string(r.Lease) != "null"
		out = append(out, remotedev.CrossNodeCandidate{NodeID: r.OwnerNodeID, DeviceID: r.DeviceID, Kind: r.Kind, Serial: r.Serial,
			Owner: r.DeviceOwner, RegistrationEpoch: r.RegistrationEpoch, Leased: leased, SessionOnly: r.SessionOnly})
	}
	return out, nil
}
