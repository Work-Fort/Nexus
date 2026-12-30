// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// strict decodes raw into m, refusing unknown fields, so a frame that only
// decodes because wire.Unmarshal ignores a misnamed field fails.
func strict(t *testing.T, raw []byte, m proto.Message) {
	t.Helper()
	if err := (protojson.UnmarshalOptions{}).Unmarshal(raw, m); err != nil {
		t.Fatalf("strict decode of %s into %T: %v", raw, m, err)
	}
}

// Every control frame decodes strictly into its Proto message and is written
// back byte for byte.
func TestControlFramesRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		raw string
		msg proto.Message
	}{
		{`{"type":"register","devices":[{"kind":"adb","serial":"s1","label":"Phone","local_id":"usb:1","busy":true},{"kind":"adb","serial":"s2"}]}`, &nexusv1.RegisterRemoteDevicesFrame{}},
		{`{"type":"stream_ready","stream_id":1}`, &nexusv1.RemoteDeviceStreamReadyFrame{}},
		{`{"type":"stream_close","stream_id":4294967295,"reason":"busy"}`, &nexusv1.RemoteDeviceStreamCloseFrame{}},
		{`{"type":"registered","devices":[{"id":"rdev_1","kind":"adb","serial":"s1","local_id":"usb:1"}]}`, &nexusv1.RemoteDevicesRegisteredFrame{}},
		{`{"type":"lease_updated","device_id":"rdev_1","lease":{"lease_id":"l1","device_id":"rdev_1","lessee":"a","vm_id":"vm-1","job_id":"j1","leased_at":"2026-12-24T04:10:00Z","expires_at":"2026-12-24T05:10:00Z","endpoint":"10.0.0.1:5555","lent_by":"u","last_stream_close":{"reason":"busy","side":"client","closed_at":"2026-12-24T04:30:00Z"}}}`, &nexusv1.RemoteDeviceLeaseUpdatedFrame{}},
		{`{"type":"lease_updated","device_id":"rdev_1"}`, &nexusv1.RemoteDeviceLeaseUpdatedFrame{}},
		{`{"type":"stream_open","stream_id":7,"device_id":"rdev_1"}`, &nexusv1.RemoteDeviceStreamOpenFrame{}},
		{`{"type":"error","code":"frame_too_large","message":"data frames carry at most 262144 bytes"}`, &nexusv1.RemoteDeviceTunnelErrorFrame{}},
	} {
		strict(t, []byte(tc.raw), tc.msg)
		got, err := wire.Marshal(tc.msg)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.raw {
			t.Errorf("got  %s\nwant %s", got, tc.raw)
		}
	}
}

// LeaseProto matches the lease JSON the tunnel sent before it used Proto.
func TestLeaseProto(t *testing.T) {
	at := time.Date(2026, 12, 24, 4, 10, 0, 0, time.UTC)
	exp := at.Add(time.Hour)
	l := domain.RemoteDeviceLease{LeaseID: "l1", DeviceID: "rdev_1", Lessee: "a", VMID: "vm-1", LeasedAt: at, ExpiresAt: &exp, Endpoint: "10.0.0.1:5555",
		LastStreamClose: &domain.RemoteDeviceStreamClose{Reason: "busy", Side: "client", ClosedAt: at}}
	got, err := wire.Marshal(LeaseProto(l))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"lease_id":"l1","device_id":"rdev_1","lessee":"a","vm_id":"vm-1","leased_at":"2026-12-24T04:10:00Z","expires_at":"2026-12-24T05:10:00Z","endpoint":"10.0.0.1:5555","last_stream_close":{"reason":"busy","side":"client","closed_at":"2026-12-24T04:10:00Z"}}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// nextRaw returns the next text frame of type typ as sent by Nexus.
func (c *client) nextRaw(typ string) []byte {
	c.t.Helper()
	deadline := time.After(waitFor)
	for {
		select {
		case b := <-c.raw:
			var head frameType
			if err := json.Unmarshal(b, &head); err == nil && head.Type == typ {
				return b
			}
		case <-deadline:
			c.t.Fatalf("timed out waiting for raw %s", typ)
		}
	}
}

// Clients may write lowerCamelCase field names; Nexus always answers in
// snake_case, and every frame it sends decodes strictly into its message.
func TestTunnelFramesLowerCamelCaseAndStrictOutput(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")

	c.send(map[string]any{"type": msgRegister, "devices": []map[string]any{{"kind": "adb", "serial": "A", "localId": "usb-A", "busy": true}}})
	var reg nexusv1.RemoteDevicesRegisteredFrame
	strict(t, c.nextRaw(msgRegistered), &reg)
	if len(reg.Devices) != 1 || reg.Devices[0].GetLocalId() != "usb-A" || reg.Devices[0].GetSerial() != "A" {
		t.Fatalf("registered = %v", &reg)
	}
	id := reg.Devices[0].GetId()
	if d, _ := e.m.Get(id); !d.Busy {
		t.Fatalf("device = %+v", d)
	}

	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id})
	if err != nil {
		t.Fatal(err)
	}
	var upd nexusv1.RemoteDeviceLeaseUpdatedFrame
	strict(t, c.nextRaw(msgLeaseUpdated), &upd)
	if upd.GetDeviceId() != id || upd.GetLease().GetLeaseId() != l.LeaseID || upd.GetLease().GetEndpoint() != l.Endpoint {
		t.Fatalf("lease_updated = %v", &upd)
	}

	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	var open nexusv1.RemoteDeviceStreamOpenFrame
	strict(t, c.nextRaw(msgStreamOpen), &open)
	if open.GetDeviceId() != id || open.GetStreamId() == 0 {
		t.Fatalf("stream_open = %v", &open)
	}
	c.send(map[string]any{"type": msgStreamReady, "streamId": open.GetStreamId()})
	eventually(t, func() bool { d, _ := e.m.Get(id); return !d.Busy }, "stream_ready with streamId")

	c.send(map[string]any{"type": msgStreamClose, "streamId": open.GetStreamId(), "reason": "bye"})
	eventually(t, func() bool {
		d, _ := e.m.Get(id)
		return d.Lease != nil && d.Lease.LastStreamClose != nil && d.Lease.LastStreamClose.Reason == "bye"
	}, "stream_close with streamId")

	// Nexus ends a stream with stream_close.
	tcp2, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	strict(t, c.nextRaw(msgStreamOpen), &open)
	c.send(map[string]any{"type": msgStreamReady, "stream_id": open.GetStreamId()})
	eventually(t, func() bool { d, _ := e.m.Get(id); return d.Lease != nil && d.Lease.LastStreamClose == nil }, "ready")
	tcp2.Close()
	var cl nexusv1.RemoteDeviceStreamCloseFrame
	strict(t, c.nextRaw(msgStreamClose), &cl)
	if cl.GetStreamId() != open.GetStreamId() || cl.GetReason() != "connection closed" {
		t.Fatalf("stream_close = %v", &cl)
	}

	// An ended lease leaves out lease.
	if err := e.m.Unlease(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	raw := c.nextRaw(msgLeaseUpdated)
	strict(t, raw, &upd)
	if want := `{"type":"lease_updated","device_id":"` + id + `","lease_generation":"1"}`; string(raw) != want {
		t.Fatalf("ended lease_updated = %s, want %s", raw, want)
	}

	// An empty snapshot is answered without a device list.
	c.send(map[string]any{"type": msgRegister, "devices": []any{}})
	if raw := c.nextRaw(msgRegistered); string(raw) != `{"type":"registered"}` {
		t.Fatalf("empty registered = %s", raw)
	}
}

func TestTunnelErrorFrames(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	for _, tc := range []struct {
		send any
		code string
	}{
		{[]int{1}, "bad_message"},
		{map[string]any{"type": "bogus"}, "unknown_type"},
		{map[string]any{"type": msgStreamReady, "stream_id": "x"}, "bad_message"},
		{map[string]any{"type": msgStreamClose, "stream_id": -1}, "bad_message"},
		{map[string]any{"type": msgRegister, "devices": "x"}, "bad_message"},
	} {
		c.send(tc.send)
		var f nexusv1.RemoteDeviceTunnelErrorFrame
		strict(t, c.nextRaw(msgError), &f)
		if f.GetCode() != tc.code || f.GetMessage() == "" {
			t.Errorf("%v: error = %v, want code %s", tc.send, &f, tc.code)
		}
	}
}
