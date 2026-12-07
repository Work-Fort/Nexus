package machine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
)

// recorder writes a program that records its arguments, one per line, to the file it is given
// first, and exits with the status it is given second.
func recorder(t *testing.T) (prog, out string) {
	t.Helper()
	dir := t.TempDir()
	prog = filepath.Join(dir, "rec.sh")
	script := "#!/bin/sh\nout=$1; code=$2; shift 2; printf '%s\\n' \"$@\" > \"$out\"; echo PRIVATE-OUTPUT; echo PRIVATE-ERROR >&2; exit \"$code\"\n"
	if err := os.WriteFile(prog, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return prog, filepath.Join(dir, "args")
}

// A resource's command runs as given: the exit status is the answer, the words reach the
// program as they are (no shell expands them, on either form), and the output goes nowhere.
func TestShellRunsAResourceCommand(t *testing.T) {
	each(t, func(t *testing.T, m domain.Machine, _ string) {
		prog, out := recorder(t)
		weird := []string{"a b", "$(touch " + out + ".pwned)", "x;y", "it's", "*", `"q"`}
		for code, want := range map[string]int{"0": 0, "3": 3, "69": 69} {
			got, err := m.Run(context.Background(), append([]string{prog, out, code}, weird...), 10*time.Second)
			if err != nil || got != want {
				t.Errorf("exit %s: got %d, %v", code, got, err)
			}
		}
		b, _ := os.ReadFile(out)
		if got := strings.TrimSuffix(string(b), "\n"); got != strings.Join(weird, "\n") {
			t.Errorf("the program got %q", got)
		}
		if _, err := os.Stat(out + ".pwned"); err == nil {
			t.Error("a word was run by a shell")
		}
	})
}

// A command that runs past its time limit is killed: an error, and no exit status.
func TestShellResourceCommandTimeout(t *testing.T) {
	each(t, func(t *testing.T, m domain.Machine, _ string) {
		start := time.Now()
		code, err := m.Run(context.Background(), []string{"/bin/sleep", "20"}, 300*time.Millisecond)
		if err == nil || code != -1 || !strings.Contains(err.Error(), "timeout") {
			t.Errorf("got %d, %v", code, err)
		}
		if time.Since(start) > 10*time.Second {
			t.Errorf("took %v", time.Since(start))
		}
	})
}

// A command that cannot be started is an error; a cancel is an error.
func TestShellResourceCommandNotStarted(t *testing.T) {
	m, _ := newShellMachine(t, "local")
	if code, err := m.Run(context.Background(), []string{"/nonexistent/example-ctl", "start"}, time.Second); err == nil || code != -1 {
		t.Errorf("not started: %d, %v", code, err)
	}
	if code, err := m.Run(context.Background(), nil, time.Second); err == nil || code != -1 {
		t.Errorf("no command: %d, %v", code, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	if code, err := m.Run(ctx, []string{"/bin/sleep", "20"}, time.Minute); err == nil || code != -1 {
		t.Errorf("cancelled: %d, %v", code, err)
	}
}

// The fake machine simulates a resource with files: a wake, ready after N checks, a host that
// never comes up, a wake that fails, and the calls it saw.
func TestFakeResource(t *testing.T) {
	dir := t.TempDir()
	m, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run := func(op string) int {
		code, err := m.Run(ctx, []string{"/opt/example/ctl", op, "harness"}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	put := func(file, text string) {
		_ = os.MkdirAll(filepath.Join(dir, "resources", "harness"), 0o700)
		if err := os.WriteFile(filepath.Join(dir, "resources", "harness", file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// down: not ready, keepalive fails
	if run("ready") != 1 || run("keepalive") != 1 {
		t.Error("a host that is down answered")
	}
	// wake, ready after 3 checks
	put("ready_after", "3")
	if run("wake") != 0 || run("ready") != 1 || run("ready") != 1 || run("ready") != 0 || run("ready") != 0 || run("keepalive") != 0 {
		t.Error("ready_after")
	}
	// gone again, a wake that fails
	_ = os.Remove(filepath.Join(dir, "resources", "harness", "ready"))
	put("wake_fails", "1")
	if run("wake") != 1 || run("ready") != 1 {
		t.Error("wake_fails")
	}
	// never
	_ = os.Remove(filepath.Join(dir, "resources", "harness", "wake_fails"))
	put("never", "1")
	if run("wake") != 0 || run("ready") != 1 || run("ready") != 1 {
		t.Error("never")
	}
	// ready_error: no exit status
	put("ready_error", "1")
	if code, err := m.Run(ctx, []string{"/opt/example/ctl", "ready", "harness"}, time.Second); err == nil || code != -1 {
		t.Errorf("ready_error: %d, %v", code, err)
	}
	// anything else is not a command the fake knows
	if code, _ := m.Run(ctx, []string{"/bin/true"}, time.Second); code != 127 {
		t.Errorf("unknown: %d", code)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "resources", "harness", "calls.log"))
	if !strings.HasPrefix(string(log), "ready 1\nkeepalive 1\nwake\nready 1\n") {
		t.Errorf("calls:\n%s", log)
	}
}
