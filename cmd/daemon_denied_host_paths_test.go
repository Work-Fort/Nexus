// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadHostSharesDeniedHostPaths(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	alice := filepath.Join(home, "alice")
	models := filepath.Join(root, "srv", "models")
	for _, d := range []string{alice, models} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(alice, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, share, denied string
		refused             bool
	}{
		{"exact", home, home, true},
		{"descendant", alice, home, true},
		{"ancestor root", "/", home, true},
		{"ancestor parent", home, alice, true},
		{"symlink into denied", link, home, true},
		{"sibling", models, home, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loadShareConfig(t, `
denied_host_paths: [`+tc.denied+`]
host_shares:
  - name: s
    host_path: `+tc.share+`
    container_path: /run/s
`)
			_, err := loadHostShares()
			if tc.refused != (err != nil) {
				t.Fatalf("share %q denied %q: err=%v want refused=%v", tc.share, tc.denied, err, tc.refused)
			}
			if err != nil && !strings.Contains(err.Error(), "denied_host_paths") {
				t.Fatalf("unclear error: %v", err)
			}
		})
	}
}

func TestLoadHostSharesRefusesRelativeDeniedHostPath(t *testing.T) {
	loadShareConfig(t, "denied_host_paths: [home]\n")
	if _, err := loadHostShares(); err == nil {
		t.Fatal("relative denied_host_paths entry accepted")
	}
}
