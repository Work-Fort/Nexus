// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func busyADB(serial string) RegisteredDevice {
	d := adb(serial)
	d.Busy = true
	return d
}

func TestRegisterTogglesBusyInPlace(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	reg := c.register(busyADB("A"))
	id := reg[0].ID
	if d, _ := e.m.Get(id); !d.Busy {
		t.Fatalf("busy not set: %+v", d)
	}
	if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id}); err != nil {
		t.Fatalf("lease of busy device refused: %v", err)
	}
	reg = c.register(adb("A"))
	if reg[0].ID != id {
		t.Fatalf("device id changed: %s -> %s", id, reg[0].ID)
	}
	d, _ := e.m.Get(id)
	if d.Busy || d.Lease == nil {
		t.Fatalf("after clear snapshot: %+v", d)
	}
	c.register(busyADB("A"))
	if d, _ := e.m.Get(id); !d.Busy || d.Lease == nil {
		t.Fatalf("after busy snapshot: %+v", d)
	}
}

func TestSelectorPrefersDevicesNotBusy(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		fixed := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
		o.Now = func() time.Time { return fixed }
	})
	c := e.dial("alice")
	reg := c.register(busyADB("A"), adb("B"), busyADB("C"))
	ids := map[string]string{}
	for _, r := range reg {
		ids[r.Serial] = r.ID
	}
	sel := []domain.RemoteDeviceSelector{{Kind: "adb"}}
	if _, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", Selectors: sel}); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.m.Get(ids["B"]); d.Lease == nil || d.Lease.JobID != "j1" {
		t.Fatalf("free device not preferred: %+v", d)
	}
	// Only busy devices remain: one is still leased (advisory), the
	// tie-break by id among equal connection times holds.
	if _, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j2", Selectors: sel}); err != nil {
		t.Fatalf("busy device not leased: %v", err)
	}
	first, second := ids["A"], ids["C"]
	if second < first {
		first, second = second, first
	}
	if d, _ := e.m.Get(first); d.Lease == nil || d.Lease.JobID != "j2" {
		t.Fatalf("tie-break: %+v", d)
	}
	if d, _ := e.m.Get(second); d.Lease != nil {
		t.Fatalf("second busy device leased: %+v", d)
	}
}

func TestStreamCloseRecordedAndClearedByReady(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	reg := c.register(busyADB("A"))
	id := reg[0].ID
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id})
	if err != nil {
		t.Fatal(err)
	}

	// The client refuses the stream: another process holds the device.
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	open := c.expect(msgStreamOpen)
	sid := open["stream_id"]
	long := "busy" + strings.Repeat("x", 600)
	c.send(map[string]any{"type": msgStreamClose, "stream_id": sid, "reason": long})
	eventually(t, func() bool {
		d, _ := e.m.Get(id)
		return d.Lease != nil && d.Lease.LastStreamClose != nil
	}, "last_stream_close recorded")
	d, _ := e.m.Get(id)
	lc := d.Lease.LastStreamClose
	if lc.Side != domain.RemoteDeviceStreamSideClient || len(lc.Reason) != domain.MaxRemoteDeviceStreamCloseReason || !strings.HasPrefix(lc.Reason, "busy") || lc.ClosedAt.IsZero() {
		t.Fatalf("last_stream_close = %+v", lc)
	}
	if !d.Busy {
		t.Fatal("busy cleared without a ready stream")
	}

	// The next stream becomes ready: busy and the last close are cleared.
	tcp2, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp2.Close()
	open = c.expect(msgStreamOpen)
	c.send(map[string]any{"type": msgStreamReady, "stream_id": open["stream_id"]})
	eventually(t, func() bool {
		d, _ := e.m.Get(id)
		return !d.Busy && d.Lease != nil && d.Lease.LastStreamClose == nil
	}, "busy and last_stream_close cleared")
}

func TestStreamCloseRecordsTCPSide(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	id := c.register(adb("A"))[0].ID
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	open := c.expect(msgStreamOpen)
	c.send(map[string]any{"type": msgStreamReady, "stream_id": open["stream_id"]})
	eventually(t, func() bool { d, _ := e.m.Get(id); return d.Lease != nil && d.Lease.LastStreamClose == nil }, "ready")
	tcp.Close()
	c.expect(msgStreamClose)
	eventually(t, func() bool {
		d, _ := e.m.Get(id)
		return d.Lease != nil && d.Lease.LastStreamClose != nil && d.Lease.LastStreamClose.Side == domain.RemoteDeviceStreamSideTCP
	}, "tcp side recorded")
}

func TestTruncateReasonKeepsUTF8(t *testing.T) {
	s := strings.Repeat("a", 255) + "é" // é is 2 bytes, crossing the cap
	got := truncateReason(s)
	if len(got) != 255 || got != strings.Repeat("a", 255) {
		t.Fatalf("len %d", len(got))
	}
	if truncateReason("busy") != "busy" {
		t.Fatal("short reason changed")
	}
}
