// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

func setup(t *testing.T) (r *helperroots.Roots, nsDir, outside string, mounts, unmounts *[]string) {
	t.Helper()
	base := t.TempDir()
	nsDir = filepath.Join(base, "nexus", "netns")
	outside = filepath.Join(base, "elsewhere")
	for _, d := range []string{nsDir, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r, err := helperroots.LoadWith(helperroots.Options{Kind: helperroots.NetNS, UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{nsDir}})
	if err != nil {
		t.Fatal(err)
	}
	mounts, unmounts = new([]string), new([]string)
	oldBind, oldUnmount := bindNetNS, unmount
	bindNetNS = func(target string) error { *mounts = append(*mounts, target); return nil }
	unmount = func(target string) error { *unmounts = append(*unmounts, target); return nil }
	t.Cleanup(func() { bindNetNS, unmount = oldBind, oldUnmount })
	return r, nsDir, outside, mounts, unmounts
}

func TestCreate(t *testing.T) {
	r, nsDir, _, mounts, _ := setup(t)
	p := filepath.Join(nsDir, "vm1")
	if err := createNetNS(r, p); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("netns file: %v %v", st, err)
	}
	if len(*mounts) != 1 {
		t.Fatalf("mounts = %q", *mounts)
	}
	if err := createNetNS(r, p); err == nil {
		t.Error("existing path: want refusal")
	}
}

func TestCreateRefuses(t *testing.T) {
	r, nsDir, outside, mounts, _ := setup(t)
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(nsDir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(nsDir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"outside roots":         filepath.Join(outside, "ns"),
		"symlink at target":     filepath.Join(nsDir, "link"),
		"through a symlink dir": filepath.Join(nsDir, "dirlink", "ns"),
		"dotdot":                nsDir + "/../../elsewhere/ns",
		"the netns dir itself":  nsDir,
		"relative":              "netns/ns",
	} {
		if err := createNetNS(r, p); err == nil {
			t.Errorf("%s: want refusal", name)
		}
	}
	if len(*mounts) != 0 {
		t.Errorf("mounted despite refusal: %q", *mounts)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Error("symlink target changed")
	}
	if _, err := os.Stat(filepath.Join(outside, "ns")); !errors.Is(err, os.ErrNotExist) {
		t.Error("created a file outside the roots")
	}
}

func TestCreateCleansUpAfterMountFailure(t *testing.T) {
	r, nsDir, _, _, _ := setup(t)
	bindNetNS = func(string) error { return errors.New("injected") }
	other := filepath.Join(nsDir, "other")
	if err := os.WriteFile(other, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := createNetNS(r, filepath.Join(nsDir, "vm1")); err == nil {
		t.Fatal("want the mount error")
	}
	ents, _ := os.ReadDir(nsDir)
	if len(ents) != 1 || ents[0].Name() != "other" {
		t.Errorf("left behind: %v", ents)
	}
}

func TestDelete(t *testing.T) {
	r, nsDir, _, _, unmounts := setup(t)
	p := filepath.Join(nsDir, "stale")
	if err := os.WriteFile(p, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := deleteNetNS(r, p); err != nil {
		t.Fatalf("stale file: %v", err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Error("stale file not removed")
	}
	if len(*unmounts) != 0 {
		t.Errorf("unmounted a non-nsfs file: %q", *unmounts)
	}
	if err := deleteNetNS(r, filepath.Join(nsDir, "missing")); err != nil {
		t.Errorf("missing: %v", err)
	}
}

func TestDeleteRefuses(t *testing.T) {
	r, nsDir, outside, _, unmounts := setup(t)
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(nsDir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(nsDir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"outside roots": victim,
		"symlink":       filepath.Join(nsDir, "link"),
		"non-nsfs dir":  filepath.Join(nsDir, "dir"),
		"the netns dir": nsDir,
		"dotdot":        nsDir + "/../../elsewhere/victim",
	} {
		if err := deleteNetNS(r, p); err == nil {
			t.Errorf("%s: want refusal", name)
		}
	}
	if len(*unmounts) != 0 {
		t.Errorf("unmounted: %q", *unmounts)
	}
	for _, p := range []string{victim, filepath.Join(nsDir, "link"), filepath.Join(nsDir, "dir")} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
}
