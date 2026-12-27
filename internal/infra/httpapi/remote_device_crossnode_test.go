// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// Cross-node attach candidates come from the replicated ownership alone:
// matching live rows other nodes own, with zero peer RPCs; nothing before the
// cutover; an error (fail closed) when the ownership cannot be read.
func TestClusterRemoteDeviceCandidates(t *testing.T) {
	future := time.Now().Add(time.Hour).UnixMilli()
	past := time.Now().Add(-time.Hour).UnixMilli()
	p := &dirPeers{httpPeers: httpPeers{self: "b", urls: map[string]string{}}, calls: map[string]int{}, active: true,
		rows: []consensus.ClusterRemoteDevice{
			{DeviceID: "d1", OwnerNodeID: "a", Active: true, Kind: "adb", Serial: "S1", DeviceOwner: "alice", LivenessExpiresAt: future},
			{DeviceID: "d2", OwnerNodeID: "a", Active: true, Kind: "adb", Serial: "S2", DeviceOwner: "alice", Lease: json.RawMessage(`{"lease_id":"rdl_x"}`)},
			{DeviceID: "d3", OwnerNodeID: "b", Active: true, Kind: "adb", Serial: "S3", DeviceOwner: "alice"},
			{DeviceID: "d4", OwnerNodeID: "c", Active: true, Kind: "adb", Serial: "S4", DeviceOwner: "alice", LivenessExpiresAt: past},
			{DeviceID: "d5", OwnerNodeID: "c", Active: true, Kind: "adb", Serial: "S5", DeviceOwner: "bob"},
			{DeviceID: "d6", OwnerNodeID: "c", Active: true, Kind: "usbmuxd", Serial: "S6", DeviceOwner: "alice"},
		}}
	ctx := context.Background()
	got, err := httpapi.ClusterRemoteDeviceCandidates(ctx, p, domain.RemoteDeviceSelector{Kind: "adb", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].DeviceID != "d1" || got[0].NodeID != "a" || got[0].Leased || got[1].DeviceID != "d2" || !got[1].Leased {
		t.Fatalf("candidates = %+v", got)
	}
	got, _ = httpapi.ClusterRemoteDeviceCandidates(ctx, p, domain.RemoteDeviceSelector{Kind: "adb", Serial: "S5"})
	if len(got) != 1 || got[0].Owner != "bob" {
		t.Fatalf("serial candidates = %+v", got)
	}
	if n := p.count("a") + p.count("c"); n != 0 {
		t.Fatalf("peer RPCs = %d, want 0", n)
	}

	p.active = false
	if got, err := httpapi.ClusterRemoteDeviceCandidates(ctx, p, domain.RemoteDeviceSelector{Kind: "adb"}); err != nil || got != nil {
		t.Fatalf("before cutover = %v, %v", got, err)
	}
	p.active, p.err = true, errors.New("no quorum")
	if _, err := httpapi.ClusterRemoteDeviceCandidates(ctx, p, domain.RemoteDeviceSelector{Kind: "adb"}); err == nil {
		t.Fatal("unreadable ownership: want error")
	}
}
