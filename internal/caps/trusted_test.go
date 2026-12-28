// SPDX-License-Identifier: Apache-2.0

package caps

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedExecutableRefusesUserOwned(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: temp files are root-owned")
	}
	p := filepath.Join(t.TempDir(), "btrfs")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustedExecutable(p); err == nil {
		t.Fatal("user-owned executable accepted")
	}
	if _, err := TrustedExecutable("relative/btrfs"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestTrustedExecutableAcceptsSystemBinary(t *testing.T) {
	for _, p := range []string{"/usr/bin/env", "/bin/sh"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if _, err := TrustedExecutable(p); err != nil {
			t.Fatalf("%s refused: %v", p, err)
		}
		return
	}
	t.Skip("no system binary to check")
}
