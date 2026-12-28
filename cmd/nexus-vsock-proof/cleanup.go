// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// nsLink returns the "net:[N]" link text of the netns fd f, as
// /proc/<pid>/ns/net reports it for processes inside that netns.
func nsLink(f *os.File) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("net:[%d]", st.Ino), nil
}

// leftovers lists live (non-zombie) processes other than self that are still
// inside netns ns (shim, QEMU, virtiofsd, helpers that joined C) or whose
// command line names sandbox id as a whole argument or argument suffix (the
// detached strace tracer and shim, wherever they run). Either may be empty
// to skip that match.
func leftovers(procRoot, ns, id string, self int) ([]int, error) {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		dir := filepath.Join(procRoot, e.Name())
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue // exited meanwhile
		}
		if _, rest, ok := bytes.Cut(stat, []byte(") ")); ok && (bytes.HasPrefix(rest, []byte("Z")) || bytes.HasPrefix(rest, []byte("X"))) {
			continue
		}
		if ns != "" {
			if l, err := vsockproof.NetNSInode(procRoot, pid); err == nil && l == ns {
				out = append(out, pid)
				continue
			}
		}
		if id != "" {
			cmd, err := os.ReadFile(filepath.Join(dir, "cmdline"))
			if err != nil {
				continue
			}
			if slices.ContainsFunc(strings.Split(string(cmd), "\x00"), func(a string) bool {
				return a == id || strings.HasSuffix(a, "="+id) || strings.HasPrefix(filepath.Base(a), id+".")
			}) {
				out = append(out, pid)
			}
		}
	}
	return out, nil
}

// requireNoLeftovers waits up to d (processes may take a moment to be
// reaped) for leftovers to be empty, then records the verdict on c.
func requireNoLeftovers(c *kataCase, what, ns, id string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		left, err := leftovers("/proc", ns, id, os.Getpid())
		if err != nil {
			return err
		}
		if len(left) == 0 {
			c.note("cleanup verified after %s: no shim, QEMU, virtiofsd, tracer or helper process left (netns %s, id %s)", what, ns, id)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("processes left after %s: pids %v", what, left)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
