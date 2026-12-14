// SPDX-License-Identifier: Apache-2.0
package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Rotation truncates the log, which moves its mtime to now. That must not
// count as container output, or an idle VM whose log once grew past the cap
// would look busy at every sweep.
func TestSweepVMLog_RotationIsNotActivity(t *testing.T) {
	dir := t.TempDir()
	s := &VMService{
		config:       VMServiceConfig{VMLogDir: dir, VMLogMaxBytes: 16},
		lastActivity: map[string]time.Time{},
		logMarks:     map[string]logMark{},
	}
	const id = "vm1"
	p := filepath.Join(dir, id+".log")
	old := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	if err := os.WriteFile(p, []byte(strings.Repeat("x", 40)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	s.lastActivity[id] = old.Add(-time.Minute)

	s.sweepVMLog(id) // counts the output (at its mtime), then rotates
	if got := s.lastActivity[id]; !got.Equal(old) {
		t.Fatalf("activity after first sweep = %v, want output time %v", got, old)
	}
	if fi, err := os.Stat(p); err != nil || fi.Size() != 0 {
		t.Fatalf("active log not truncated: %v %v", fi, err)
	}
	if b, err := os.ReadFile(p + ".1"); err != nil || len(b) != 16 {
		t.Fatalf("rotated log = %d bytes, %v; want 16", len(b), err)
	}

	s.sweepVMLog(id)
	s.sweepVMLog(id)
	if got := s.lastActivity[id]; !got.Equal(old) {
		t.Fatalf("rotation counted as activity: %v, want %v", got, old)
	}

	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("new\n") //nolint:errcheck
	f.Close()
	now := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, now, now); err != nil {
		t.Fatal(err)
	}
	s.sweepVMLog(id)
	if got := s.lastActivity[id]; !got.Equal(now.UTC()) {
		t.Fatalf("new output after rotation not counted: %v, want %v", got, now)
	}
}

func TestVMLogPath_RejectsUnsafeIDs(t *testing.T) {
	s := &VMService{config: VMServiceConfig{VMLogDir: "/logs"}}
	for _, id := range []string{"", ".", "..", "../x", "a/b", "a\\b", strings.Repeat("a", 200)} {
		if p := s.vmLogPath(id); p != "" {
			t.Errorf("vmLogPath(%q) = %q, want none", id, p)
		}
	}
	if p := s.vmLogPath("abc123"); p != "/logs/abc123.log" {
		t.Fatalf("vmLogPath = %q", p)
	}
}
