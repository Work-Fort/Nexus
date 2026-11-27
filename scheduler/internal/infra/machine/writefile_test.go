package machine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// WriteFile makes the directory, writes the bytes whole (quotes and newlines included), makes the
// file readable by everyone, replaces an older one and leaves no temporary file.
func TestShellWriteFile(t *testing.T) {
	m, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "job one", "engine-config.yaml")
	for _, text := range []string{"a: \"it's\"\nb: 1\n", "c: 2\n"} {
		if err := m.WriteFile(context.Background(), dest, []byte(text)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(dest); string(got) != text {
			t.Errorf("file %q, want %q", got, text)
		}
	}
	if st, err := os.Stat(dest); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("mode: %v %v", st, err)
	}
	if left, _ := filepath.Glob(dest + ".*"); len(left) != 0 {
		t.Errorf("left over: %v", left)
	}
	for _, bad := range []string{"relative/x", "/a\nb"} {
		if err := m.WriteFile(context.Background(), bad, []byte("x")); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
