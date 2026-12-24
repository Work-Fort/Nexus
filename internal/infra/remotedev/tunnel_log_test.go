// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

// capturedRecord is one log line with its attributes resolved.
type capturedRecord struct {
	level slog.Level
	msg   string
	attrs map[string]slog.Value
}

// captureHandler is a slog.Handler that keeps every record.
type captureHandler struct {
	mu   *sync.Mutex
	recs *[]capturedRecord
}

func newCaptureHandler() *captureHandler {
	return &captureHandler{mu: &sync.Mutex{}, recs: &[]capturedRecord{}}
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *captureHandler) WithGroup(string) slog.Handler            { return h }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	rec := capturedRecord{level: r.Level, msg: r.Message, attrs: map[string]slog.Value{}}
	r.Attrs(func(a slog.Attr) bool { rec.attrs[a.Key] = a.Value.Resolve(); return true })
	h.mu.Lock()
	*h.recs = append(*h.recs, rec)
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) withMsg(msg string) []capturedRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []capturedRecord
	for _, r := range *h.recs {
		if r.msg == msg {
			out = append(out, r)
		}
	}
	return out
}

const streamClosedMsg = "remote device stream closed"

// waitOne waits for a record with msg, then checks no second one follows.
func waitOne(t *testing.T, h *captureHandler, msg string) capturedRecord {
	t.Helper()
	eventually(t, func() bool { return len(h.withMsg(msg)) > 0 }, "log line "+msg)
	time.Sleep(20 * time.Millisecond)
	recs := h.withMsg(msg)
	if len(recs) != 1 {
		t.Fatalf("%d %q lines, want 1: %+v", len(recs), msg, recs)
	}
	return recs[0]
}

func checkAttr(t *testing.T, r capturedRecord, key, want string) {
	t.Helper()
	v, ok := r.attrs[key]
	if !ok {
		t.Fatalf("no %s in %+v", key, r.attrs)
	}
	if want != "" && v.String() != want {
		t.Fatalf("%s = %q, want %q", key, v.String(), want)
	}
}

func checkStreamClosed(t *testing.T, r capturedRecord, leaseID, deviceID, reason, side string, level slog.Level) {
	t.Helper()
	if r.level != level {
		t.Fatalf("level = %v, want %v", r.level, level)
	}
	checkAttr(t, r, "lease", leaseID)
	checkAttr(t, r, "device", deviceID)
	checkAttr(t, r, "stream", "")
	checkAttr(t, r, "reason", reason)
	checkAttr(t, r, "side", side)
	checkAttr(t, r, "bytes_to_device", "")
	checkAttr(t, r, "bytes_from_device", "")
	checkAttr(t, r, "duration", "")
}

func newLoggedEnv(t *testing.T, readyTimeout time.Duration) (*testEnv, *captureHandler) {
	h := newCaptureHandler()
	e := newEnv(t, func(o *Options) {
		o.Log = slog.New(h)
		if readyTimeout > 0 {
			o.ReadyTimeout = readyTimeout
		}
	})
	return e, h
}

func TestStreamCloseLogClientReason(t *testing.T) {
	e, h := newLoggedEnv(t, 0)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	id := uint32(c.expect(msgStreamOpen)["stream_id"].(float64))
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id})
	if _, err := tcp.Write([]byte("host:version")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.bin:
	case <-time.After(waitFor):
		t.Fatal("no data frame")
	}
	c.send(map[string]any{"type": msgStreamClose, "stream_id": id, "reason": "usb reset"})
	r := waitOne(t, h, streamClosedMsg)
	checkStreamClosed(t, r, l.LeaseID, reg[0].ID, "usb reset", sideClient, slog.LevelInfo)
	if got := r.attrs["bytes_to_device"].Int64(); got != int64(len("host:version")) {
		t.Fatalf("bytes_to_device = %d", got)
	}
}

func TestStreamCloseLogTCPEnd(t *testing.T) {
	e, h := newLoggedEnv(t, 0)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	id := uint32(c.expect(msgStreamOpen)["stream_id"].(float64))
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id})
	c.sendData(id, []byte("OKAY"))
	buf := make([]byte, 4)
	_ = tcp.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := tcp.Read(buf); err != nil {
		t.Fatal(err)
	}
	_ = tcp.Close()
	c.expect(msgStreamClose)
	r := waitOne(t, h, streamClosedMsg)
	checkStreamClosed(t, r, l.LeaseID, reg[0].ID, "connection closed", sideTCP, slog.LevelInfo)
	if got := r.attrs["bytes_from_device"].Int64(); got != 4 {
		t.Fatalf("bytes_from_device = %d", got)
	}
}

func TestStreamCloseLogReadyTimeout(t *testing.T) {
	e, h := newLoggedEnv(t, 20*time.Millisecond)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	c.expect(msgStreamOpen)
	c.expect(msgStreamClose)
	r := waitOne(t, h, streamClosedMsg)
	checkStreamClosed(t, r, l.LeaseID, reg[0].ID, reasonReadyTimeout, sideBridge, slog.LevelWarn)
}

func TestConnRefusedAfterLeaseEndsLogged(t *testing.T) {
	e, h := newLoggedEnv(t, 0)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	e.m.mu.Lock()
	lp := e.m.leases[l.LeaseID]
	e.m.mu.Unlock()
	if err := e.m.Unlease(context.Background(), reg[0].ID); err != nil {
		t.Fatal(err)
	}
	// A connection accepted just before the lease ended reaches handleConn
	// after it.
	srv, cli := net.Pipe()
	defer cli.Close()
	e.m.handleConn(lp, srv)
	r := waitOne(t, h, "remote device connection refused: lease ended")
	checkAttr(t, r, "lease", l.LeaseID)
	checkAttr(t, r, "device", reg[0].ID)
	if n := len(h.withMsg(streamClosedMsg)); n != 0 {
		t.Fatalf("%d stream close lines for a refused connection", n)
	}
	_ = cli.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := cli.Read(make([]byte, 1)); err == nil {
		t.Fatal("refused connection not closed")
	}
}
