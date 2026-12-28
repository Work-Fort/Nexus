// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func TestConfine(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "nexus")
	outside := filepath.Join(base, "home") // a non-Nexus btrfs path such as /home
	for _, d := range []string{filepath.Join(root, "drives", "d1"), outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "drives", "escape")); err != nil {
		t.Fatal(err)
	}
	var err error
	roots, err = helperroots.LoadWith(helperroots.Options{UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { roots = nil })

	for _, p := range []string{root, filepath.Join(root, "drives"), filepath.Join(root, "drives", "d1")} {
		got, err := confine(p)
		if err != nil || !strings.HasPrefix(got, "/proc/self/fd/") {
			t.Errorf("%s: %q, %v", p, got, err)
		}
		var st os.FileInfo
		if st, err = os.Lstat(got); err != nil || !st.IsDir() {
			t.Errorf("%s: %q does not lstat as the directory: %v", p, got, err)
		}
	}
	for name, p := range map[string]string{
		"outside":        outside,
		"symlink escape": filepath.Join(root, "drives", "escape"),
		"dotdot":         root + "/../home",
		"relative":       "drives/d1",
	} {
		if _, err := confine(p); err == nil {
			t.Errorf("%s: want refusal", name)
		}
	}
	// Every command refuses an outside path before touching btrfs.
	for name, args := range map[string][]string{
		"group-ensure": {outside, "1/300", "4096"},
		"group-assign": {outside, "1/300"},
		"usage":        {outside},
	} {
		var err error
		switch name {
		case "group-ensure":
			err = groupEnsure(args)
		case "group-assign":
			err = groupAssign(args)
		case "usage":
			err = usage(args)
		}
		if err == nil || !strings.Contains(err.Error(), "outside") {
			t.Errorf("%s outside: err = %v", name, err)
		}
	}
}
