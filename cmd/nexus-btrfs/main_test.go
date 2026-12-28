// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/caps"
	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func setup(t *testing.T) (r *helperroots.Roots, root, outside string) {
	t.Helper()
	base := t.TempDir()
	root = filepath.Join(base, "nexus")
	outside = filepath.Join(base, "home") // a non-Nexus directory such as /home
	for _, d := range []string{filepath.Join(root, "drives", "snap"), outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "drives", "escape")); err != nil {
		t.Fatal(err)
	}
	r, err := helperroots.LoadWith(helperroots.Options{UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	return r, root, outside
}

func openFds(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestBuildArgs(t *testing.T) {
	r, root, _ := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	for _, args := range [][]string{
		{"send", snap},
		{"send", "-p", snap, snap},
		{"receive", filepath.Join(root, "drives")},
		{"set-readonly", snap, "true"},
		{"set-readonly", snap, "false"},
	} {
		argv, fds, err := buildArgs(r, args)
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		for _, a := range argv {
			if strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "/proc/self/fd/") {
				t.Errorf("%q: btrfs is given path %s, not an fd", args, a)
			}
		}
		closeAll(fds)
	}
}

func TestBuildArgsRefusesOutsideRoots(t *testing.T) {
	r, root, outside := setup(t)
	snap := filepath.Join(root, "drives", "snap")
	escape := filepath.Join(root, "drives", "escape")
	before := openFds(t)
	for name, args := range map[string][]string{
		"send outside":            {"send", outside},
		"send symlink escape":     {"send", escape},
		"send parent outside":     {"send", "-p", outside, snap},
		"send subvol outside":     {"send", "-p", snap, outside},
		"receive outside":         {"receive", outside},
		"receive symlink":         {"receive", escape},
		"receive dotdot":          {"receive", root + "/../home"},
		"set-readonly outside":    {"set-readonly", outside, "true"},
		"set-readonly symlink":    {"set-readonly", escape, "true"},
		"set-readonly bad value":  {"set-readonly", snap, "yes"},
		"set-readonly relative":   {"set-readonly", "drives/snap", "true"},
		"unknown":                 {"subvolume", "delete", snap},
		"no args":                 {},
		"send too many arguments": {"send", snap, snap},
	} {
		if _, _, err := buildArgs(r, args); err == nil {
			t.Errorf("%s: want refusal", name)
		}
	}
	// A failure part way (send -p with a good parent, bad subvolume) closes
	// what it opened.
	if after := openFds(t); after != before {
		t.Errorf("open fds: %d before, %d after refusals", before, after)
	}
}

func TestFindBtrfsIgnoresCallerControlledDirs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "btrfs"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := caps.FindTrusted(filepath.Join(dir, "btrfs")); err == nil {
		t.Error("a btrfs not owned by root: want refusal")
	}
}

func TestBtrfsCandidatesAreSystemPaths(t *testing.T) {
	for _, p := range btrfsCandidates {
		if !filepath.IsAbs(p) || filepath.Base(p) != "btrfs" || !strings.Contains(caps.SafePath, filepath.Dir(p)) {
			t.Errorf("candidate %q is not a btrfs in a system directory", p)
		}
	}
}
