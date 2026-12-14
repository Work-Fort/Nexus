// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTaskLogIO(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vm-logs")
	logPath := filepath.Join(dir, "vm1.log")

	for _, tc := range []struct {
		name, logPath, runtime, wantStdout string
	}{
		{"no log path", "", "io.containerd.runc.v2", ""},
		{"kata discards", logPath, "io.containerd.kata.v2", ""},
		{"runc logs to file", logPath, "io.containerd.runc.v2", "file://" + logPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creator, err := taskLogIO(tc.logPath, tc.runtime)
			if err != nil {
				t.Fatalf("taskLogIO: %v", err)
			}
			got, err := creator("vm1")
			if err != nil {
				t.Fatalf("creator: %v", err)
			}
			if cfg := got.Config(); cfg.Stdout != tc.wantStdout || cfg.Stderr != tc.wantStdout {
				t.Fatalf("config = %+v, want stdout/stderr %q", cfg, tc.wantStdout)
			}
		})
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("log dir not created: %v", err)
	}
}
