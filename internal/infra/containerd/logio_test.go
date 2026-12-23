// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/vmlog"
)

const (
	runcRuntime = "io.containerd.runc.v2"
	kataRuntime = "io.containerd.kata.v2"
)

// writeScript writes an executable shell script and returns its path.
func writeScript(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTaskLog(t *testing.T) {
	dir := t.TempDir()
	logger := writeScript(t, filepath.Join(dir, "vm logger"), "")
	logPath := filepath.Join(dir, "vm logs", "vm1.log")
	fileURI := "file://" + strings.ReplaceAll(logPath, " ", "%20")
	for _, tc := range []struct {
		name, logPath, runtime, logger string
		want, wantNotCaptured          string
	}{
		{name: "no log path", runtime: runcRuntime, logger: logger},
		{name: "kata, no log path", runtime: kataRuntime, logger: logger},
		{name: "runc", logPath: logPath, runtime: runcRuntime, logger: logger, want: "binary"},
		{name: "runc, missing logger", logPath: logPath, runtime: runcRuntime, logger: logger + "x", want: fileURI},
		{name: "runc, no logger", logPath: logPath, runtime: runcRuntime, want: fileURI},
		{name: "kata", logPath: logPath, runtime: kataRuntime, logger: logger, want: "binary"},
		{name: "kata, missing logger", logPath: logPath, runtime: kataRuntime, logger: logger + "x", wantNotCaptured: notCapturedNoLogger},
		{name: "kata, no logger", logPath: logPath, runtime: kataRuntime, wantNotCaptured: notCapturedNoLogger},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PATH", t.TempDir()) // no Kata shim to ask
			r := &Runtime{vmLogger: tc.logger}
			tl, err := r.taskLog(context.Background(), "vm1", tc.logPath, tc.runtime)
			if err != nil {
				t.Fatalf("taskLog: %v", err)
			}
			got, err := tl.io("vm1")
			if err != nil {
				t.Fatalf("creator: %v", err)
			}
			if tl.notCaptured != tc.wantNotCaptured {
				t.Errorf("not captured = %q, want %q", tl.notCaptured, tc.wantNotCaptured)
			}
			cfg := got.Config()
			if cfg.Stdout != cfg.Stderr {
				t.Errorf("stdout %q, stderr %q; want the same", cfg.Stdout, cfg.Stderr)
			}
			if tc.want != "binary" {
				if cfg.Stdout != tc.want || tl.marker != "" {
					t.Errorf("stdout = %q, marker = %q; want %q and no marker", cfg.Stdout, tl.marker, tc.want)
				}
				return
			}
			u, err := url.Parse(cfg.Stdout)
			if err != nil {
				t.Fatal(err)
			}
			wantArgs := url.Values{"log": {logPath}, "marker": {tl.marker}}
			if u.Scheme != "binary" || u.Path != logger || u.Query().Encode() != wantArgs.Encode() || tl.marker == "" {
				t.Errorf("stdout = %q, marker = %q", cfg.Stdout, tl.marker)
			}
		})
	}
	// The daemon, not a root shim, must create the log.
	if fi, err := os.Stat(logPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("log file = %v, %v; want it created 0600", fi, err)
	}
}

func TestShimRunsLogger(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"Kata Containers containerd shim (Rust): id: io.containerd.kata.v2, version: 4.4.0, commit: abc", true},
		{"Kata Containers containerd shim (Rust): id: io.containerd.kata.v2, version: 4.0.0, commit: abc", true},
		{"Kata Containers containerd shim (Rust): id: io.containerd.kata.v2, version: 3.32.0, commit: abc", false},
		{`Kata Containers containerd shim (Golang): id: "io.containerd.kata.v2", version: 3.2.0, commit: abc`, true},
		{`Kata Containers containerd shim (Golang): id: "io.containerd.kata.v2", version: 2.5.0, commit: abc`, true},
		{`Kata Containers containerd shim: id: "io.containerd.kata.v2", version: 2.4.0, commit: abc`, false},
		{"something else", true},
	} {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		shim := writeScript(t, filepath.Join(dir, "containerd-shim-kata-v2"), `[ "$1" = --version ] && echo '`+tc.version+`'`)
		for _, runtime := range []string{kataRuntime, shim} {
			if _, ok := shimRunsLogger(context.Background(), runtime); ok != tc.want {
				t.Errorf("%s: %q = %v, want %v", runtime, tc.version, ok, tc.want)
			}
		}
	}
	t.Setenv("PATH", t.TempDir())
	if _, ok := shimRunsLogger(context.Background(), kataRuntime); !ok {
		t.Error("a shim that cannot be found must not stop the logger")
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

// loggingShim plays a shim that logs as it is told to when the task starts.
func loggingShim(call, stdout string) error {
	u, err := url.Parse(stdout)
	if err != nil || call != "start" || u.Scheme != "binary" {
		return err
	}
	return os.WriteFile(u.Query().Get("marker"), nil, 0o644)
}

func TestStartLogCapture(t *testing.T) {
	defer func(d time.Duration) { loggerMarkerWait = d }(loggerMarkerWait)
	loggerMarkerWait = 20 * time.Millisecond

	for _, tc := range []struct {
		name, runtime string
		shim          func(call, stdout string) error
		noLogger      bool
		shimVersion   string
		want          string // reason reported
		wantScheme    string
	}{
		{name: "runc", runtime: runcRuntime, shim: loggingShim, wantScheme: "binary"},
		{name: "runc ignores the logger", runtime: runcRuntime, want: notCapturedNoStart, wantScheme: "binary"},
		{name: "runc, missing logger", runtime: runcRuntime, noLogger: true, wantScheme: "file"},
		{name: "kata", runtime: kataRuntime, shim: loggingShim, wantScheme: "binary"},
		// A marker left by an earlier start must not count.
		{name: "kata ignores the logger", runtime: kataRuntime, want: notCapturedNoMarker, wantScheme: "binary"},
		{name: "missing logger", runtime: kataRuntime, noLogger: true, want: notCapturedNoLogger},
		{name: "old shim", runtime: kataRuntime, shimVersion: "Kata Containers containerd shim (Rust): id: x, version: 3.32.0, commit: y",
			want: notCapturedOldShim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			if !tc.noLogger {
				writeScript(t, filepath.Join(dir, DefaultVMLogger), "")
			}
			if tc.shimVersion != "" {
				writeScript(t, filepath.Join(dir, "containerd-shim-kata-v2"), "echo '"+tc.shimVersion+"'")
			}
			logPath := filepath.Join(dir, "vm1.log")
			if err := os.WriteFile(logPath+domain.LogMarkerSuffix, nil, 0o644); err != nil {
				t.Fatal(err)
			}

			e := newRecreateEnv(t)
			e.runtime.SetVMLogger(DefaultVMLogger)
			e.containers.record.Runtime.Name = tc.runtime
			e.tasks.shim = tc.shim
			var reports []string
			err := e.runtime.Start(context.Background(), "vm1", domain.WithLogPath(logPath),
				domain.WithLogCaptureReport(func(r string) { reports = append(reports, r) }))
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if !slices.Equal(reports, []string{tc.want}) {
				t.Errorf("reports = %q, want %q", reports, tc.want)
			}
			if len(e.tasks.stdouts) != 1 || e.tasks.deletes != 0 {
				t.Fatalf("created %d tasks, deleted %d; want one start", len(e.tasks.stdouts), e.tasks.deletes)
			}
			if scheme, _, _ := strings.Cut(e.tasks.stdouts[0], ":"); scheme != tc.wantScheme {
				t.Errorf("stdout = %q, want scheme %q", e.tasks.stdouts[0], tc.wantScheme)
			}
		})
	}
}

// The main process may have run before a start failed, so it is never repeated.
func TestFailedStartIsNotRepeated(t *testing.T) {
	for _, runtime := range []string{runcRuntime, kataRuntime} {
		for _, call := range []string{"create", "start"} {
			for _, stuck := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s %s stuck=%v", runtime, call, stuck), func(t *testing.T) {
					dir := t.TempDir()
					t.Setenv("PATH", dir)
					writeScript(t, filepath.Join(dir, DefaultVMLogger), "")
					e := newRecreateEnv(t)
					e.runtime.SetVMLogger(DefaultVMLogger)
					e.containers.record.Runtime.Name = runtime
					e.tasks.stuckRunning = stuck
					e.tasks.shim = func(c, _ string) error {
						if c == call {
							return errors.New("open binary logger")
						}
						return nil
					}
					reported := false
					err := e.runtime.Start(context.Background(), "vm1",
						domain.WithLogPath(filepath.Join(dir, "vm1.log")),
						domain.WithLogCaptureReport(func(string) { reported = true }))
					if err == nil || !strings.Contains(err.Error(), "open binary logger") {
						t.Fatalf("Start = %v, want the shim's error", err)
					}
					wantDeletes := 0
					if call == "start" {
						wantDeletes = 1
					}
					if len(e.tasks.stdouts) != 1 || e.tasks.deletes != wantDeletes || reported {
						t.Errorf("created %d tasks, deleted %d, reported = %v; want 1, %d, false",
							len(e.tasks.stdouts), e.tasks.deletes, reported, wantDeletes)
					}
				})
			}
		}
	}
}

// The URI the daemon hands to the shim makes the real logger write the log,
// with each line's stream and time, for runc and Kata VMs alike.
func TestStartRunsRealLogger(t *testing.T) {
	logger := filepath.Join(t.TempDir(), DefaultVMLogger)
	if out, err := exec.Command("go", "build", "-o", logger, "../../../cmd/nexus-vm-logger").CombinedOutput(); err != nil {
		t.Fatalf("build logger: %v\n%s", err, out)
	}
	for _, runtime := range []string{runcRuntime, kataRuntime} {
		t.Run(runtime, func(t *testing.T) { testStartRunsRealLogger(t, logger, runtime) })
	}
}

func testStartRunsRealLogger(t *testing.T, logger, runtime string) {
	dir := t.TempDir()
	t.Setenv("PATH", dir) // no Kata shim to ask
	e := newRecreateEnv(t)
	e.runtime.SetVMLogger(logger)
	e.containers.record.Runtime.Name = runtime
	var cmd *exec.Cmd
	// As the shims do: the query becomes the arguments.
	e.tasks.shim = func(call, stdout string) error {
		if call != "start" {
			return nil
		}
		u, err := url.Parse(stdout)
		if err != nil {
			return err
		}
		var args []string
		for k, v := range u.Query() {
			args = append(args, k, v[0])
		}
		out := filepath.Join(dir, "output")
		if err := os.WriteFile(out, []byte("hello\n"), 0o600); err != nil {
			return err
		}
		stdoutR, err := os.Open(out)
		if err != nil {
			return err
		}
		stderrR, err := os.Open(os.DevNull)
		if err != nil {
			return err
		}
		readyR, readyW, err := os.Pipe()
		if err != nil {
			return err
		}
		cmd = exec.Command(u.Path, args...)
		cmd.ExtraFiles = []*os.File{stdoutR, stderrR, readyW}
		err = cmd.Start()
		for _, f := range cmd.ExtraFiles {
			f.Close() //nolint:errcheck
		}
		if err != nil {
			return err
		}
		readyR.Read(make([]byte, 1)) //nolint:errcheck // EOF is ready too
		return readyR.Close()
	}

	logPath := filepath.Join(dir, "vm logs", "vm 1&2.log")
	reason := "no report"
	if err := e.runtime.Start(context.Background(), "vm1", domain.WithLogPath(logPath),
		domain.WithLogCaptureReport(func(r string) { reason = r })); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if reason != "" {
		t.Errorf("not captured: %q", reason)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("logger: %v", err)
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	recs, rest := vmlog.Parse(b, 0)
	if rest != 0 || len(recs) != 1 {
		t.Fatalf("log = %q: %d records, %d bytes left", b, len(recs), rest)
	}
	if r := recs[0]; string(r.Text) != "hello" || r.Stream != vmlog.Stdout || r.Time.IsZero() || r.Partial {
		t.Errorf("record = %+v (text %q), want stdout line hello with a time", r, r.Text)
	}
}
