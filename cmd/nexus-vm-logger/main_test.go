// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/vmlog"
)

const testTimeout = 10 * time.Second

var loggerBin string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "nexus-vm-logger")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir) //nolint:errcheck
		loggerBin = filepath.Join(dir, "nexus-vm-logger")
		if out, err := exec.Command("go", "build", "-o", loggerBin, ".").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build: %v\n%s", err, out)
			return 1
		}
		return m.Run()
	}())
}

// shim runs the logger as a shim does: the VM's output on fd 3 and 4, readiness
// on fd 5, and only the container's ID and namespace in the environment.
type shim struct {
	cmd            *exec.Cmd
	stdout, stderr *os.File
	diag           bytes.Buffer
	done           chan error
}

// startLogger returns once the logger is ready.
func startLogger(t *testing.T, args ...string) *shim {
	t.Helper()
	pipe := func() (r, w *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() }) //nolint:errcheck
		return r, w
	}
	outR, outW := pipe()
	errR, errW := pipe()
	readyR, readyW := pipe()

	s := &shim{cmd: exec.Command(loggerBin, args...), stdout: outW, stderr: errW, done: make(chan error, 1)}
	s.cmd.Env = []string{"CONTAINER_ID=vm1", "CONTAINER_NAMESPACE=test"}
	s.cmd.ExtraFiles = []*os.File{outR, errR, readyW}
	s.cmd.Stderr = &s.diag
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.cmd.Process.Kill() }) //nolint:errcheck
	for _, f := range []*os.File{outR, errR, readyW} {
		f.Close() //nolint:errcheck
	}
	readyR.SetReadDeadline(time.Now().Add(testTimeout)) //nolint:errcheck
	if _, err := readyR.Read(make([]byte, 1)); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("not ready: %v", err)
	}
	go func() { s.done <- s.cmd.Wait() }()
	return s
}

// write fails the test if the logger stops reading.
func (s *shim) write(t *testing.T, f *os.File, data string) {
	t.Helper()
	f.SetWriteDeadline(time.Now().Add(testTimeout)) //nolint:errcheck
	if _, err := io.WriteString(f, data); err != nil {
		t.Fatalf("the VM's write failed: %v", err)
	}
}

// wait returns how the logger ended.
func (s *shim) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.done:
		return err
	case <-time.After(testTimeout):
		t.Fatal("logger still running")
		return nil
	}
}

func (s *shim) closeOutput() {
	s.stdout.Close() //nolint:errcheck
	s.stderr.Close() //nolint:errcheck
}

// logFiles returns the paths of an existing log and of a marker.
func logFiles(t *testing.T, content string) (logPath, marker string) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "vm 1.log")
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath, logPath + ".marker"
}

func waitForLog(t *testing.T, path, want string) {
	t.Helper()
	var got []byte
	for deadline := time.Now().Add(testTimeout); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if got, _ = os.ReadFile(path); plainText(got) == want {
			return
		}
	}
	t.Fatalf("log = %q, want %q", got, want)
}

// plainText returns a log as the text the VM wrote.
func plainText(log []byte) string {
	recs, _ := vmlog.Parse(log, 0)
	var b strings.Builder
	for _, r := range recs {
		b.Write(r.Text)
		if !r.Partial {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func TestRecordsStreamAndTime(t *testing.T) {
	logPath, marker := logFiles(t, "old unframed\n")
	s := startLogger(t, "log", logPath, "marker", marker)
	before := time.Now()
	s.write(t, s.stdout, "out\n")
	waitForLog(t, logPath, "old unframed\nout\n")
	s.write(t, s.stderr, "err")
	waitForLog(t, logPath, "old unframed\nout\nerr")
	s.closeOutput()
	if err := s.wait(t); err != nil {
		t.Errorf("logger: %v", err)
	}
	data, _ := os.ReadFile(logPath)
	recs, rest := vmlog.Parse(data, 0)
	if rest != 0 || len(recs) != 3 {
		t.Fatalf("records = %+v, rest %d", recs, rest)
	}
	if recs[0].Stream != "" || !recs[0].Time.IsZero() {
		t.Errorf("unframed line = %+v, want no stream or time", recs[0])
	}
	if recs[1].Stream != vmlog.Stdout || recs[1].Partial || recs[1].Time.Before(before.Add(-time.Second)) {
		t.Errorf("stdout record = %+v", recs[1])
	}
	if recs[2].Stream != vmlog.Stderr || !recs[2].Partial || recs[2].Time.IsZero() {
		t.Errorf("stderr record = %+v", recs[2])
	}
}

func TestLogsBothStreamsUntilEOF(t *testing.T) {
	logPath, marker := logFiles(t, "earlier\n")
	s := startLogger(t, "marker", marker, "log", logPath)
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("ready without a marker: %v", err)
	}
	s.write(t, s.stdout, "out\n")
	waitForLog(t, logPath, "earlier\nout\n")
	s.write(t, s.stderr, "err\n")
	waitForLog(t, logPath, "earlier\nout\nerr\n")

	// One stream's end does not end the other.
	s.stdout.Close() //nolint:errcheck
	s.write(t, s.stderr, "last words")
	s.stderr.Close() //nolint:errcheck
	if err := s.wait(t); err != nil {
		t.Errorf("logger: %v", err)
	}
	waitForLog(t, logPath, "earlier\nout\nerr\nlast words")
	if fi, err := os.Stat(logPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("log = %v, %v; want its mode kept", fi, err)
	}
}

// The shim sends SIGTERM as soon as it has closed the pipes.
func TestSIGTERMLosesNothing(t *testing.T) {
	logPath, marker := logFiles(t, "")
	s := startLogger(t, "log", logPath, "marker", marker)
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	s.write(t, s.stdout, "after the signal\n")
	s.closeOutput()
	if err := s.wait(t); err != nil {
		t.Errorf("logger: %v", err)
	}
	waitForLog(t, logPath, "after the signal\n")
}

func TestRotationWhileWriting(t *testing.T) {
	logPath, marker := logFiles(t, "")
	s := startLogger(t, "log", logPath, "marker", marker)
	s.write(t, s.stdout, "before\n")
	waitForLog(t, logPath, "before\n")
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	// At offset 0, without a hole.
	s.write(t, s.stdout, "after\n")
	waitForLog(t, logPath, "after\n")
}

// More than a pipe holds, so a logger that stopped reading would block the VM.
var muchOutput = strings.Repeat("x", 1<<20)

func TestFailingWritesDoNotBlockTheVM(t *testing.T) {
	logPath, marker := logFiles(t, "")
	// A file size limit makes the log's writes fail, as a full disk does.
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 4096, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	s := startLogger(t, "log", logPath, "marker", marker)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}

	s.write(t, s.stdout, muchOutput)
	s.write(t, s.stderr, muchOutput)
	if fi, err := os.Stat(logPath); err != nil || fi.Size() != 4096 {
		t.Fatalf("log = %v, %v; want it full at 4096 bytes", fi, err)
	}
	// Logging resumes once there is room again. Earlier output still in the
	// pipe may come first, and fill the log again.
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	s.write(t, s.stdout, "resumed\n")
	s.closeOutput()
	if err := s.wait(t); err != nil {
		t.Errorf("logger: %v", err)
	}
	if b, _ := os.ReadFile(logPath); len(b) == 0 {
		t.Error("nothing logged after there was room again")
	}
}

func TestRefusedLogKeepsDraining(t *testing.T) {
	logPath, marker := logFiles(t, "untouched")
	dir := filepath.Dir(logPath)
	link, fifo := filepath.Join(dir, "link"), filepath.Join(dir, "fifo")
	if err := os.Symlink(logPath, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	for name, args := range map[string][]string{
		"symlink":         {"log", link, "marker", marker},
		"fifo":            {"log", fifo, "marker", marker},
		"directory":       {"log", dir, "marker", marker},
		"missing":         {"log", missing, "marker", marker},
		"relative path":   {"log", "vm1.log", "marker", marker},
		"relative marker": {"log", logPath, "marker", "marker"},
		"no arguments":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := startLogger(t, args...)
			s.write(t, s.stdout, muchOutput)
			s.write(t, s.stderr, muchOutput)
			s.closeOutput()
			if err := s.wait(t); err == nil || s.diag.Len() == 0 {
				t.Errorf("logger: %v, %q; want a failure and a message", err, s.diag.String())
			}
			if _, err := os.Lstat(marker); err == nil {
				t.Error("marker left without a log")
			}
		})
	}
	if b, _ := os.ReadFile(logPath); string(b) != "untouched" {
		t.Errorf("symlink target = %d bytes, want it untouched", len(b))
	}
	if _, err := os.Lstat(missing); err == nil {
		t.Error("created a missing log, which root would then own")
	}
}

func TestMarkerSymlinkRefused(t *testing.T) {
	logPath, marker := logFiles(t, "")
	target := filepath.Join(filepath.Dir(logPath), "target")
	if err := os.Symlink(target, marker); err != nil {
		t.Fatal(err)
	}
	s := startLogger(t, "log", logPath, "marker", marker)
	s.closeOutput()
	if err := s.wait(t); err == nil {
		t.Error("logger accepted a symlink as the marker")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Error("created the marker symlink's target")
	}
}
