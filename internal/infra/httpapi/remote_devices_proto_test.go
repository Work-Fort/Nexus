// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// A lease with lent_by, lessee, vm_id, job_id and expires_at round-trips
// through the generated workfort.nexus.v1.RemoteDeviceLease.
func TestRemoteDeviceLeaseRoundTripsThroughProto(t *testing.T) {
	exp := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	l := domain.RemoteDeviceLease{LeaseID: "l1", DeviceID: "d1", Lessee: "bob", LentBy: "alice", VMID: "vm-1", JobID: "job-1",
		LeasedAt: exp.Add(-time.Hour), ExpiresAt: &exp, Endpoint: "127.0.0.1:5555"}
	b, err := wire.Marshal(httpapi.RemoteDeviceLeaseProto(l))
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	if err := json.Unmarshal(b, &keys); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"lent_by": "alice", "lessee": "bob", "vm_id": "vm-1", "job_id": "job-1", "expires_at": "2026-12-25T10:00:00Z"} {
		if keys[k] != want {
			t.Errorf("%s = %v, want %q (body %s)", k, keys[k], want, b)
		}
	}
	var got nexusv1.RemoteDeviceLease
	if err := wire.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(&got, httpapi.RemoteDeviceLeaseProto(l)) {
		t.Errorf("round trip: got %v", &got)
	}
}

// The lease and list answers decode strictly (no unknown keys) as their
// generated types, and the lease body is read with its generated type.
func TestRemoteDeviceAnswersAreProtoTyped(t *testing.T) {
	s, _, id := lendServer(t)
	path := "/v1/remote-devices/" + id + "/lease"
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	// lowerCamelCase names are accepted too, as the generated readers do.
	resp, body := s.doAs(mtlsCaller("alice"), http.MethodPost, path, map[string]any{"vmId": "phone", "expiresAt": exp.Format(time.RFC3339)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lease: %d %v", resp.StatusCode, body)
	}
	strict := func(v any, m proto.Message) {
		t.Helper()
		b, _ := json.Marshal(v)
		if err := protojson.Unmarshal(b, m); err != nil {
			t.Fatalf("decode %s as %T: %v", b, m, err)
		}
	}
	var lease nexusv1.RemoteDeviceLease
	strict(body, &lease)
	if lease.GetLentBy() != "alice" || lease.GetVmId() != "vm-phone" || lease.GetExpiresAt() != exp.Format(time.RFC3339) {
		t.Errorf("lease = %v", &lease)
	}
	resp, body = s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"leaseId": lease.GetLeaseId(), "ttlSec": 600})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("extend: %d %v", resp.StatusCode, body)
	}
	var extended nexusv1.RemoteDeviceLease
	strict(body, &extended)
	if extended.GetLeaseId() != lease.GetLeaseId() || extended.GetExpiresAt() == lease.GetExpiresAt() {
		t.Errorf("extended = %v", &extended)
	}
	resp, body = s.do(http.MethodGet, "/v1/remote-devices", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d", resp.StatusCode)
	}
	var list nexusv1.RemoteDeviceList
	strict(body, &list)
	if len(list.GetDevices()) != 1 || list.GetDevices()[0].GetLease().GetLentBy() != "alice" || list.GetDevices()[0].GetOwner() != "alice" {
		t.Errorf("list = %v", &list)
	}
}

// A busy device and a lease's last stream close map to RemoteDevice.busy and
// RemoteDeviceLease.last_stream_close.
func TestRemoteDeviceBusyAndLastStreamCloseInProto(t *testing.T) {
	closed := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	devs := []domain.RemoteDevice{
		{ID: "d1", Kind: "adb", Busy: true, Lease: &domain.RemoteDeviceLease{LeaseID: "l1", DeviceID: "d1",
			LastStreamClose: &domain.RemoteDeviceStreamClose{Reason: "busy", Side: "client", ClosedAt: closed}}},
		{ID: "d2", Kind: "adb"},
	}
	b, err := wire.Marshal(httpapi.RemoteDeviceListProto(devs))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Devices[0]["busy"] != true {
		t.Errorf("busy missing: %s", b)
	}
	if _, ok := got.Devices[1]["busy"]; ok {
		t.Errorf("free device lists busy: %s", b)
	}
	lc, _ := got.Devices[0]["lease"].(map[string]any)["last_stream_close"].(map[string]any)
	if lc["reason"] != "busy" || lc["side"] != "client" || lc["closed_at"] != "2026-12-24T08:00:00Z" {
		t.Errorf("last_stream_close = %v (body %s)", lc, b)
	}
}
