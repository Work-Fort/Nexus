// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/app"
)

// captureJSONLog sends the default logger to a buffer in the daemon's format
// (cmd/root.go). The JSON formatter panics on a nil *time.Time.
func captureJSONLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Default()
	log.SetDefault(log.NewWithOptions(&buf, log.Options{
		ReportTimestamp: true,
		TimeFormat:      "2006-01-02T15:04:05.000Z07:00",
		Level:           log.DebugLevel,
		ReportCaller:    true,
		Formatter:       log.JSONFormatter,
	}))
	t.Cleanup(func() { log.SetDefault(old) })
	return &buf
}

// loggedEntries returns the log lines with message msg and empties buf.
func loggedEntries(t *testing.T, buf *bytes.Buffer, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		var e map[string]any
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if e["msg"] == msg {
			out = append(out, e)
		}
	}
	buf.Reset()
	return out
}

func wantLogged(t *testing.T, buf *bytes.Buffer, msg string, want map[string]string) {
	t.Helper()
	got := loggedEntries(t, buf, msg)
	if len(got) != 1 {
		t.Fatalf("%d %q log lines, want 1: %v", len(got), msg, got)
	}
	for k, v := range want {
		if got[0][k] != v {
			t.Errorf("%q logs %s = %v, want %q", msg, k, got[0][k], v)
		}
	}
}

func TestDriveSnapshotExpiryLoggedAsJSON(t *testing.T) {
	buf := captureJSONLog(t)
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")

	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	wantLogged(t, buf, "drive snapshot created", map[string]string{"kind": "manual", "expires_at": "never"})

	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "brief", ExpiresIn: time.Hour}); err != nil {
		t.Fatal(err)
	}
	wantLogged(t, buf, "drive snapshot created", map[string]string{"expires_at": "2026-12-23T04:00:00Z"})

	at := snapClockStart.Add(24 * time.Hour)
	if _, err := e.svc.SetDriveSnapshotExpiry(asCaller("backup"), snap.ID, &at); err != nil {
		t.Fatal(err)
	}
	wantLogged(t, buf, "drive snapshot expiry changed", map[string]string{"from": "never", "to": "2026-12-24T03:00:00Z"})

	if _, err := e.svc.SetDriveSnapshotExpiry(asCaller("backup"), snap.ID, nil); err != nil {
		t.Fatal(err)
	}
	wantLogged(t, buf, "drive snapshot expiry changed", map[string]string{"from": "2026-12-24T03:00:00Z", "to": "never"})
}

func TestScheduledDriveSnapshotLoggedAsJSON(t *testing.T) {
	buf := captureJSONLog(t)
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	p := hourly("hourly")
	p.Tags = ptr([]string{"state"})
	e.schedule(t, p)

	if got := e.pass(t, snapClockStart.Add(time.Hour)); got.Runs != 1 || got.Taken != 1 {
		t.Fatalf("pass = %+v", got)
	}
	wantLogged(t, buf, "drive snapshot created", map[string]string{"kind": "scheduled", "expires_at": "never"})
}

func TestPreDeleteDriveSnapshotLoggedAsJSON(t *testing.T) {
	buf := captureJSONLog(t)
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	buf.Reset()

	*e.now = snapClockStart.Add(time.Minute)
	if err := e.svc.DeleteDrive(asCaller("me"), "state"); err != nil {
		t.Fatal(err)
	}
	wantLogged(t, buf, "drive snapshot created", map[string]string{"kind": "pre-delete", "expires_at": "never"})
}
