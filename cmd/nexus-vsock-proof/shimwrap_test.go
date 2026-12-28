// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestShimAction(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-namespace", "k8s.io", "-address", "/a", "-publish-binary", "/p", "-id", "x", "start"}, "start"},
		{[]string{"-debug", "-id=x", "start"}, "start"},
		{[]string{"-id", "start", "delete"}, "delete"},
		{[]string{"-namespace", "start", "-id", "x"}, ""},
		{[]string{"-namespace", "n", "-id", "x", "-address", "/a"}, ""},
		{[]string{"-info"}, ""},
	} {
		if got := shimAction(tc.args); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.args, got, tc.want)
		}
	}
}

// runRelay runs script under startAndRelay and returns everything written to
// the output pipe, read to EOF. The script's process group is killed at the
// end of the test.
func runRelay(t *testing.T, script string, timeout time.Duration) (string, *exec.Cmd, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	cmd := exec.Command("sh", "-c", script)
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	})
	began := time.Now()
	relayErr := startAndRelay(nil, cmd, w, timeout)
	if d := time.Since(began); d > 2*time.Second {
		t.Fatalf("relay took %s", d)
	}
	if relayErr != nil {
		w.Close()
	}
	if err := r.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("output not closed: %v", err)
	}
	return string(out), cmd, relayErr
}

func TestStartAndRelayWithDaemonHoldingStdout(t *testing.T) {
	const addr = "unix:///run/x.sock"
	for name, script := range map[string]string{
		"line, parent running": "sleep 30 & echo " + addr + "; wait",
		"line, parent exits":   "sleep 30 & echo " + addr,
		"no newline":           "sleep 30 & printf %s " + addr,
		"noise first":          "sleep 30 & echo hello; echo " + addr,
	} {
		t.Run(name, func(t *testing.T) {
			out, cmd, err := runRelay(t, script, 5*time.Second)
			if err != nil || out != addr {
				t.Fatalf("got %q, %v", out, err)
			}
			if err := syscall.Kill(-cmd.Process.Pid, 0); err != nil {
				t.Fatalf("background process is gone: %v", err)
			}
		})
	}
}

func TestStartAndRelayFailures(t *testing.T) {
	for name, tc := range map[string]struct{ script, want string }{
		"non-zero exit": {"sleep 30 & printf unix:///x; exit 3", "exit status 3"},
		"no address":    {"sleep 30 & exit 0", "without an address"},
		"timeout":       {"sleep 30", "within"},
	} {
		t.Run(name, func(t *testing.T) {
			out, _, err := runRelay(t, tc.script, time.Second)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out != "" {
				t.Fatalf("got %q, %v", out, err)
			}
		})
	}
}
