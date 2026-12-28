// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLeftovers(t *testing.T) {
	root := t.TempDir()
	mk := func(pid, state, ns string, argv ...string) {
		d := filepath.Join(root, pid)
		if err := os.MkdirAll(filepath.Join(d, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "stat"), []byte(pid+" (x y) "+state+" 1 2"), 0o644)
		cmd := ""
		for _, a := range argv {
			cmd += a + "\x00"
		}
		_ = os.WriteFile(filepath.Join(d, "cmdline"), []byte(cmd), 0o644)
		if ns != "" {
			if err := os.Symlink(ns, filepath.Join(d, "ns", "net")); err != nil {
				t.Fatal(err)
			}
		}
	}
	const c, host, id = "net:[42]", "net:[1]", "nx-run-c1"
	mk("10", "S", c, "qemu-system-x86_64")                                 // in C
	mk("11", "S", host, "strace", "-D", "-o", "/tmp/"+id+".trace", "shim") // tracer by log name
	mk("12", "S", host, "containerd-shim-kata-v2", "-id", id, "start")     // shim by -id
	mk("13", "Z", c, "dead")                                               // zombie
	mk("14", "S", host, "shim", "-id", id+"2")                             // other sandbox
	mk("15", "S", host, "shim", "-id="+id)                                 // -id=ID form
	mk("16", "S", c, "self")
	mk("notapid", "S", c)
	got, err := leftovers(root, c, id, 16)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, []int{10, 11, 12, 15}) {
		t.Fatalf("got %v", got)
	}
	if got, _ := leftovers(root, "net:[99]", "", 0); len(got) != 0 {
		t.Fatalf("unrelated netns: %v", got)
	}
}
