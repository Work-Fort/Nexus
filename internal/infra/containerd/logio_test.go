// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestTaskLogIO(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "vm logs", "vm1.log")
	for _, tc := range []struct {
		name, logPath, want string
	}{
		{"no log path", "", ""},
		{"log path", logPath, "file://" + strings.ReplaceAll(logPath, " ", "%20")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creator, uri, err := taskLogIO(tc.logPath)
			if err != nil {
				t.Fatalf("taskLogIO: %v", err)
			}
			got, err := creator("vm1")
			if err != nil {
				t.Fatalf("creator: %v", err)
			}
			if cfg := got.Config(); cfg.Stdout != tc.want || cfg.Stderr != tc.want || uri != tc.want {
				t.Fatalf("config = %+v, uri = %q, want %q", cfg, uri, tc.want)
			}
		})
	}
	// The daemon, not the root shim, must create the log.
	if fi, err := os.Stat(logPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("log file = %v, %v; want it created 0600", fi, err)
	}
}

func TestPrepareLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vm1.log")
	if err := os.WriteFile(path, []byte("earlier\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareLogFile(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "earlier\n" {
		t.Fatalf("log = %q, want it kept", b)
	}

	if os.Geteuid() == 0 {
		t.Skip("root can write to any file")
	}
	// As one the shim created as root.
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := prepareLogFile(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path + ".1"); string(b) != "earlier\n" {
		t.Fatalf("backup = %q, want the unwritable log", b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() != 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("log = %v, %v; want a new one", fi, err)
	}
}

// fileShim opens the log in the given call, as a shim with file:// support
// does: runc's when the task is created, Kata's when it starts.
func fileShim(openIn string) func(call, stdout string) error {
	return func(call, stdout string) error {
		path, ok := strings.CutPrefix(stdout, "file://")
		if !ok || call != openIn {
			return nil
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		return f.Close()
	}
}

// rejectingShim fails the given call for a file:// stdout, with msg formatted
// with the URI.
func rejectingShim(failIn, msg string) func(call, stdout string) error {
	return func(call, stdout string) error {
		if call != failIn || !strings.HasPrefix(stdout, "file://") {
			return nil
		}
		return errors.New(strings.ReplaceAll(msg, "URI", stdout))
	}
}

func TestStartLogCapture(t *testing.T) {
	const kata, runc = "io.containerd.kata.v2", "io.containerd.runc.v2"
	const rustError = "Others(\"failed to handle message start container\\n\\nCaused by:\\n    0: open stdout\\n    1: No such file or directory (os error 2)\")"
	for _, tc := range []struct {
		name, runtime string
		shim          func(call, stdout string) error
		stuckRunning  bool
		want          string // reason reported
		wantDeletes   int
		wantDiscard   bool // started again without a log
	}{
		{name: "runc", runtime: runc, shim: fileShim("create")},
		{name: "kata", runtime: kata, shim: fileShim("start")},
		{name: "old kata go shim", runtime: kata, shim: rejectingShim("start", "stat URI: no such file or directory"),
			stuckRunning: true, want: notCapturedRejected, wantDeletes: 1, wantDiscard: true},
		{name: "unknown scheme", runtime: kata, shim: rejectingShim("start", "unknown STDIO scheme file"),
			want: notCapturedRejected, wantDeletes: 1, wantDiscard: true},
		{name: "kata rust shim at start", runtime: kata, shim: rejectingShim("start", rustError),
			want: notCapturedRejected, wantDeletes: 1, wantDiscard: true},
		{name: "kata rust shim at create", runtime: kata, shim: rejectingShim("create", rustError),
			want: notCapturedRejected, wantDiscard: true},
		{name: "silently ignored", runtime: kata, want: notCapturedIgnored},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRecreateEnv(t)
			e.containers.record.Runtime.Name = tc.runtime
			e.tasks.shim, e.tasks.stuckRunning = tc.shim, tc.stuckRunning
			logPath := filepath.Join(t.TempDir(), "vm1.log")
			var reports []string
			err := e.runtime.Start(context.Background(), "vm1", domain.WithLogPath(logPath),
				domain.WithLogCaptureReport(func(r string) { reports = append(reports, r) }))
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if !slices.Equal(reports, []string{tc.want}) {
				t.Errorf("reports = %q, want %q", reports, tc.want)
			}
			wantStdouts := []string{"file://" + logPath}
			if tc.wantDiscard {
				wantStdouts = append(wantStdouts, "")
			}
			if !slices.Equal(e.tasks.stdouts, wantStdouts) {
				t.Errorf("task stdouts = %q, want %q", e.tasks.stdouts, wantStdouts)
			}
			if e.tasks.deletes != tc.wantDeletes {
				t.Errorf("deleted %d tasks, want %d", e.tasks.deletes, tc.wantDeletes)
			}
		})
	}
}

func TestStartReturnsOtherTaskErrors(t *testing.T) {
	for _, call := range []string{"create", "start"} {
		for _, msg := range []string{
			"failed to launch the hypervisor",
			"stat /run/vc/vm: no such file or directory",
			"failed to creat io stream: open /logs/vm1.log: no space left on device",
		} {
			t.Run(fmt.Sprintf("%s: %s", call, msg), func(t *testing.T) {
				e := newRecreateEnv(t)
				e.containers.record.Runtime.Name = "io.containerd.kata.v2"
				e.tasks.shim = rejectingShim(call, msg)
				reported := false
				err := e.runtime.Start(context.Background(), "vm1",
					domain.WithLogPath(filepath.Join(t.TempDir(), "vm1.log")),
					domain.WithLogCaptureReport(func(string) { reported = true }))
				if err == nil || !strings.Contains(err.Error(), msg) {
					t.Fatalf("Start = %v, want %q", err, msg)
				}
				if len(e.tasks.stdouts) != 1 || reported {
					t.Errorf("tasks created = %d, reported = %v; want no retry", len(e.tasks.stdouts), reported)
				}
			})
		}
	}
}

func TestStartFallbackFailureKeepsBothErrors(t *testing.T) {
	e := newRecreateEnv(t)
	e.tasks.shim = func(call, stdout string) error {
		switch {
		case call != "start":
			return nil
		case stdout == "":
			return errors.New("boom")
		}
		return errors.New("unknown STDIO scheme file")
	}
	err := e.runtime.Start(context.Background(), "vm1", domain.WithLogPath(filepath.Join(t.TempDir(), "vm1.log")))
	if err == nil || !strings.Contains(err.Error(), "boom") || !strings.Contains(err.Error(), "unknown STDIO scheme") {
		t.Fatalf("Start = %v, want both errors", err)
	}
}
