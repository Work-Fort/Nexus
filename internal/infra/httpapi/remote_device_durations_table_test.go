// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"errors"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// Peer attach durations: conflicting modes and past deadlines are refused,
// long ones (beyond the old 7-day cap and beyond int32 seconds) accepted, and
// no duration stays the finite default.
func TestPeerAttachDurationModes(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	future := timestamppb.New(now.Add(time.Hour))
	bad := map[string]func(*nexusv1.PeerAttachRemoteDeviceRequest){
		"ttl_sec + until_revoked":    func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec, r.UntilRevoked = 60, true },
		"expires_at + until_revoked": func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec, r.ExpiresAt, r.UntilRevoked = 0, future, true },
		"ttl_sec + expires_at":       func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec, r.ExpiresAt = 60, future },
		"past expires_at":            func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec, r.ExpiresAt = 0, timestamppb.New(now.Add(-time.Second)) },
		"negative ttl_sec":           func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec = -1 },
	}
	for name, mut := range bad {
		r := attachReq()
		mut(r)
		if _, err := peerAttachDuration(r, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := attachReq()
	r.TtlSec = 8 * 24 * 3600
	if d, err := peerAttachDuration(r, now); err != nil || !d.expiresAt.Equal(now.Add(8*24*time.Hour)) || d.untilRevoked {
		t.Errorf("> 7d ttl_sec: %+v %v", d, err)
	}
	far := now.Add(100 * 365 * 24 * time.Hour) // beyond int32 seconds
	r = attachReq()
	r.TtlSec, r.ExpiresAt = 0, timestamppb.New(far)
	if d, err := peerAttachDuration(r, now); err != nil || !d.expiresAt.Equal(far) {
		t.Errorf("far expires_at: %+v %v", d, err)
	}
	r = attachReq()
	r.TtlSec, r.UntilRevoked = 0, true
	if d, err := peerAttachDuration(r, now); err != nil || !d.untilRevoked || !d.expiresAt.IsZero() {
		t.Errorf("until_revoked: %+v %v", d, err)
	}
	r = attachReq()
	r.TtlSec = 0
	if d, err := peerAttachDuration(r, now); err != nil || d.untilRevoked || !d.expiresAt.Equal(now.Add(remotedev.DefaultStandaloneTTL)) {
		t.Errorf("absent duration must stay the finite default: %+v %v", d, err)
	}
}

// VM-create selectors parse ttl_sec, expires_at and until_revoked and refuse
// conflicting modes with a validation error (400).
func TestRemoteDeviceSelectorDurations(t *testing.T) {
	exp := time.Now().Add(400 * 24 * time.Hour).UTC()
	sels := toRemoteDeviceSelectors([]remoteDeviceSel{
		{Kind: "adb", UntilRevoked: true},
		{Kind: "serial", TTLSec: 9 * 24 * 3600},
		{Kind: "browser", ExpiresAt: &exp},
		{Kind: "phone"},
	})
	if !sels[0].UntilRevoked || sels[0].TTL != 0 || !sels[0].ExpiresAt.IsZero() {
		t.Errorf("until_revoked: %+v", sels[0])
	}
	if sels[1].TTL != 9*24*time.Hour {
		t.Errorf("ttl_sec: %+v", sels[1])
	}
	if !sels[2].ExpiresAt.Equal(exp) {
		t.Errorf("expires_at: %+v", sels[2])
	}
	if sels[3].UntilRevoked || sels[3].TTL != 0 || !sels[3].ExpiresAt.IsZero() {
		t.Errorf("absent duration must not become until_revoked: %+v", sels[3])
	}
	if err := domain.ValidateRemoteDeviceSelectors(sels); err != nil {
		t.Fatalf("valid selectors refused: %v", err)
	}
	for name, s := range map[string]remoteDeviceSel{
		"until_revoked + ttl_sec":    {Kind: "adb", UntilRevoked: true, TTLSec: 60},
		"until_revoked + expires_at": {Kind: "adb", UntilRevoked: true, ExpiresAt: &exp},
		"ttl_sec + expires_at":       {Kind: "adb", TTLSec: 60, ExpiresAt: &exp},
		"negative ttl_sec":           {Kind: "adb", TTLSec: -1},
	} {
		err := domain.ValidateRemoteDeviceSelectors(toRemoteDeviceSelectors([]remoteDeviceSel{s}))
		if !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: %v, want a validation error", name, err)
		}
	}
}
