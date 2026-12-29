// SPDX-License-Identifier: Apache-2.0

package steprun

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// payloads are arguments systemd would rewrite on an ExecStart line: environment
// expansions, specifiers, quotes and newlines.
var payloads = []string{"${VAR}", "${VAR:-default}", "$HOME", "%i", "%n", "it's \"quoted\"", "two\nlines", "$$"}

// A systemd step's command goes to the supervisor through a private argv file, never on the
// systemd-run command line, and the supervisor runs it verbatim. systemd-run is a stand-in
// that logs its arguments.
func TestDetachedSystemdPassesTheCommandThroughAFile(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	runLog := filepath.Join(dir, "systemd-run.log")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("systemd-run", "for a in \"$@\"; do printf '%s\\0' \"$a\" >> "+runLog+"; done\n")
	write("systemctl", "case \"$2\" in is-active) echo inactive;; show) echo 0;; esac\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	out := filepath.Join(dir, "out")
	script := `printf '%s\0' "$@" > "$OUT"; printf '%s|%s' "${UNSET_VAR:-default}" "${SET_VAR}" > "$OUT.shell"`
	argv := append([]string{"/bin/sh", "-c", script, "sh"}, payloads...)
	status := filepath.Join(dir, "s.status.json")
	d := &Detached{Exe: "/bin/true", Systemd: true, Poll: 10 * time.Millisecond, Alive: 10 * time.Millisecond}
	p, err := d.Start(context.Background(), domain.StepCommand{
		Argv: argv, Name: "nexus-step-j3-1-r0", StatusPath: status, LogPath: filepath.Join(dir, "log"),
		Env: map[string]string{"OUT": out, "SET_VAR": "set"}, Properties: []string{"MemoryMax=2G"}, MaxSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	p.Stop(context.Background())

	b, err := os.ReadFile(runLog)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	for _, a := range args {
		if strings.Contains(a, script) || strings.Contains(a, "${VAR") || strings.Contains(a, "%i") {
			t.Errorf("the step's command is on the systemd-run command line: %q", a)
		}
	}
	for _, want := range []string{"--property=KillMode=control-group", "--property=TimeoutStopSec=20", "--property=UMask=0077",
		"--property=RuntimeMaxSec=120", "--property=MemoryMax=2G", "--memory-events", "step-exec"} {
		if !slices.Contains(args, want) {
			t.Errorf("systemd-run arguments lack %q: %q", want, args)
		}
	}
	se := slices.Index(args, "step-exec")
	if slices.Contains(args[se:], "--") || slices.Contains(args[se:], "/bin/sh") {
		t.Errorf("a command follows the supervisor's flags: %q", args)
	}
	i := slices.Index(args, "--argv-file")
	if i < 0 || i+1 >= len(args) {
		t.Fatalf("no --argv-file: %q", args)
	}
	argvFile := args[i+1]
	if argvFile != status+".argv" {
		t.Errorf("argv file %q", argvFile)
	}
	if fi, err := os.Stat(argvFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("argv file: %v %v", fi, err)
	}
	var got []string
	b, _ = os.ReadFile(argvFile)
	if err := json.Unmarshal(b, &got); err != nil || !slices.Equal(got, argv) {
		t.Fatalf("argv file holds %q (%v), want %q", got, err, argv)
	}

	// what the unit runs: the supervisor with the files the daemon left
	envFile := args[slices.Index(args, "--env-file")+1]
	if err := Supervise(status, filepath.Join(dir, "log"), dir, envFile, argvFile, 0, "", nil); err != nil {
		t.Fatal(err)
	}
	if st, ok := readStatus(status); !ok || st.Exit != 0 {
		t.Fatalf("status %+v %v", st, ok)
	}
	b, _ = os.ReadFile(out)
	if gotArgs := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00"); !slices.Equal(gotArgs, payloads) {
		t.Errorf("the command got %q, want %q", gotArgs, payloads)
	}
	if b, _ = os.ReadFile(out + ".shell"); string(b) != "default|set" {
		t.Errorf("the shell's own expansions gave %q, want %q", b, "default|set")
	}
	if _, err := os.Stat(argvFile); !os.IsNotExist(err) {
		t.Errorf("the argv file was not removed: %v", err)
	}
}

// The supervisor's command line carries the argv file, never the step's command.
func TestSupervisorArgsCarryNoCommand(t *testing.T) {
	dir := t.TempDir()
	c := domain.StepCommand{Argv: append([]string{"/bin/true"}, payloads...), StatusPath: filepath.Join(dir, "s"), LogPath: filepath.Join(dir, "log"), Dir: dir}
	sup := supervisorArgs("/x/nexus", c, "/e", "/a", false)
	want := []string{"/x/nexus", "step-exec", "--status", c.StatusPath, "--log", c.LogPath, "--dir", dir, "--env-file", "/e", "--argv-file", "/a", "--max-seconds", "0"}
	if !slices.Equal(sup, want) {
		t.Errorf("supervisor args %q, want %q", sup, want)
	}
}

// The supervisor's own arguments survive systemd's environment expansion: "$" is doubled.
func TestEscapeDollars(t *testing.T) {
	got := escapeDollars([]string{"/work/a$b", "${X}", "plain"})
	if want := []string{"/work/a$$b", "$${X}", "plain"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// A step without systemd runs its command from the argv file verbatim, too.
func TestDetachedWithoutSystemdRunsTheCommandVerbatim(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	argv := append([]string{"/bin/sh", "-c", `printf '%s\0' "$@" > "$OUT"`, "sh"}, payloads...)
	t.Setenv("NEXUS_TEST_STEP_EXEC", "1")
	d := &Detached{Exe: exe, Poll: 10 * time.Millisecond, Alive: 50 * time.Millisecond}
	p, err := d.Start(context.Background(), domain.StepCommand{
		Argv: argv, Name: "s", StatusPath: filepath.Join(dir, "s.status"), Dir: dir, Env: map[string]string{"OUT": out},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(20 * time.Second):
		p.Stop(context.Background())
		t.Fatal("the step did not end")
	}
	if p.ExitCode() != 0 {
		t.Fatalf("exit %d", p.ExitCode())
	}
	b, _ := os.ReadFile(out)
	if gotArgs := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00"); !slices.Equal(gotArgs, payloads) {
		t.Errorf("the command got %q, want %q", gotArgs, payloads)
	}
}

// Without an argv file the command is the arguments, as before; with one, it is the file's,
// and an unreadable file still leaves a status.
func TestSuperviseArgvFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	status := filepath.Join(dir, "a.status")
	if err := Supervise(status, "", dir, "", "", 0, "", []string{"/bin/sh", "-c", `printf '%s' "$0" > ` + out, "${VAR}"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "${VAR}" {
		t.Errorf("direct argv: got %q", b)
	}
	if err := Supervise(status, "", dir, "", filepath.Join(dir, "absent"), 0, "", nil); err == nil {
		t.Error("an absent argv file is no error")
	}
	if st, ok := readStatus(status); !ok || st.Exit != -1 {
		t.Errorf("absent argv file: status %+v %v", st, ok)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Supervise(status, "", dir, "", bad, 0, "", nil); err == nil {
		t.Error("a malformed argv file is no error")
	}
	if err := Supervise(status, "", dir, "", bad, 0, "", []string{"true"}); err == nil {
		t.Error("a command both in a file and on the command line is no error")
	}
}
