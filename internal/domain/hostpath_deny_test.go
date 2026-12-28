// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckDeniedHostPath(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	alice := filepath.Join(home, "alice")
	models := filepath.Join(root, "srv", "models")
	for _, d := range []string{alice, models} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	linkInto := filepath.Join(root, "link-into")
	if err := os.Symlink(alice, linkInto); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(root, "link-root")
	if err := os.Symlink(root, linkRoot); err != nil {
		t.Fatal(err)
	}
	linkHomeDenied := filepath.Join(root, "denied-link")
	if err := os.Symlink(home, linkHomeDenied); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		candidate string
		denied    []string
		refused   bool
	}{
		{"exact", home, []string{home}, true},
		{"descendant", alice, []string{home}, true},
		{"descendant not existing", filepath.Join(alice, "new", "dir"), []string{home}, true},
		{"ancestor root", "/", []string{home}, true},
		{"ancestor parent", home, []string{alice}, true},
		{"ancestor tmp root", root, []string{home}, true},
		{"symlink into denied", linkInto, []string{home}, true},
		{"symlink to ancestor", linkRoot, []string{home}, true},
		{"denied entry is symlink", alice, []string{linkHomeDenied}, true},
		{"sibling allowed", models, []string{home}, false},
		{"prefix sibling allowed", filepath.Join(root, "homework"), []string{home}, false},
		{"empty deny list", home, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckDeniedHostPath(tc.candidate, tc.denied)
			if tc.refused && err == nil {
				t.Fatalf("expected refusal for %q with denied %v", tc.candidate, tc.denied)
			}
			if !tc.refused && err != nil {
				t.Fatalf("unexpected refusal: %v", err)
			}
			if tc.refused && !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}

func TestValidateDeniedHostPaths(t *testing.T) {
	if err := ValidateDeniedHostPaths([]string{"/home", "/root"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDeniedHostPaths([]string{"home"}); err == nil {
		t.Fatal("relative entry accepted")
	}
}
