package machine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The fake machine simulates resources (see domain.ResourceSettings) with files, as it does
// its other switches. A command is an argument list [anything, op, name]: op is wake, ready
// or keepalive and name the resource; the program in front is ignored, so a test can write
// any absolute path there. The resource's directory is resources/<name> under the machine's
// root:
//
//	ready            exists: the resource is up (ready exits 0, keepalive works)
//	ready_after      a number N: after a wake, the Nth ready check finds it up (default 1)
//	never            exists: it never comes up (a wake does not start it)
//	wake_fails       exists: wake exits 1 and starts nothing
//	wake_delay       seconds (a number): wake returns only after this long, as a command
//	                 that blocks until the host answers does
//	keepalive_fails  exists: keepalive exits 1
//	ready_error      exists: ready cannot be run at all (an error, no exit status)
//	calls.log        one line per command run: "wake", "ready 0", "ready 1", "keepalive 0"...
//
// A wake that works leaves the file waking; each ready check after it counts in polls.

func (m *Fake) resDir(name string) string { return filepath.Join(m.root, "resources", name) }

func (m *Fake) resHas(name, file string) bool {
	_, err := os.Stat(filepath.Join(m.resDir(name), file))
	return err == nil
}

func (m *Fake) resRead(name, file string) string {
	b, _ := os.ReadFile(filepath.Join(m.resDir(name), file))
	return strings.TrimSpace(string(b))
}

func (m *Fake) resPut(name, file, text string) {
	_ = os.MkdirAll(m.resDir(name), 0o700)
	_ = os.WriteFile(filepath.Join(m.resDir(name), file), []byte(text), 0o600)
}

func (m *Fake) resLog(name, line string) {
	_ = os.MkdirAll(m.resDir(name), 0o700)
	m.appendLine(filepath.Join("resources", name, "calls.log"), line)
}

// wake simulates the wake command. It starts the host at once and, with wake_delay, returns
// only after that many seconds (the real command blocks until the host answers); the machine
// is not locked meanwhile, so readiness checks go on. A run that ctx ends returns an error.
func (m *Fake) wake(ctx context.Context, name string) (int, error) {
	m.mu.Lock()
	m.resLog(name, "wake")
	fails := m.resHas(name, "wake_fails")
	if !fails && !m.resHas(name, "never") && !m.resHas(name, "ready") {
		m.resPut(name, "waking", "1")
		m.resPut(name, "polls", "0")
	}
	delay, _ := strconv.ParseFloat(m.resRead(name, "wake_delay"), 64)
	m.mu.Unlock()
	if delay > 0 {
		t := time.NewTimer(time.Duration(delay * float64(time.Second)))
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}
	if fails {
		return 1, nil
	}
	return 0, nil
}

// Run implements domain.ResourceCommands for the fake machine.
func (m *Fake) Run(ctx context.Context, argv []string, _ time.Duration) (int, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	if len(argv) != 3 || !domain.ValidResourceName(argv[2]) {
		return 127, nil // not a command the fake knows
	}
	op, name := argv[1], argv[2]
	if op == "wake" {
		return m.wake(ctx, name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch op {
	case "ready":
		if m.resHas(name, "ready_error") {
			return -1, errors.New("not started")
		}
		code := 1
		switch {
		case m.resHas(name, "never"):
		case m.resHas(name, "ready"):
			code = 0
		case m.resHas(name, "waking"):
			polls, _ := strconv.Atoi(m.resRead(name, "polls"))
			polls++
			m.resPut(name, "polls", strconv.Itoa(polls))
			after := 1
			if n, err := strconv.Atoi(m.resRead(name, "ready_after")); err == nil && n > 0 {
				after = n
			}
			if polls >= after {
				m.resPut(name, "ready", "1")
				_ = os.Remove(filepath.Join(m.resDir(name), "waking"))
				code = 0
			}
		}
		m.resLog(name, "ready "+strconv.Itoa(code))
		return code, nil
	case "keepalive":
		code := 0
		if m.resHas(name, "keepalive_fails") || !m.resHas(name, "ready") {
			code = 1
		}
		m.resLog(name, "keepalive "+strconv.Itoa(code))
		return code, nil
	}
	return 127, nil
}
