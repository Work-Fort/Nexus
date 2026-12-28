// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// strace (900) is never in its own trace: the traced root is the shim (100),
// which spawns QEMU (102) and virtiofsd (110), whose sandbox child (111)
// unshares a private netns.
const lineageTrace = `100 clone(child_stack=NULL, flags=SIGCHLD) = 102
102 openat(AT_FDCWD</>, "/dev/vhost-vsock", O_RDWR|O_CLOEXEC) = 17</dev/vhost-vsock>
102 socket(AF_VSOCK, SOCK_STREAM|SOCK_CLOEXEC, 0) = 20<socket:[901]>
100 clone(child_stack=NULL, flags=SIGCHLD) = 110
110 clone(child_stack=NULL, flags=CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET|SIGCHLD) = 111
111 socket(AF_UNIX, SOCK_STREAM, 0) = 4<socket:[903]>
`

func TestVerifyTraceLineage(t *testing.T) {
	const c = "net:[4026533245]"
	ev, err := vsockproof.ParseTrace(strings.NewReader(lineageTrace))
	if err != nil {
		t.Fatal(err)
	}
	v := vsockproof.AnalyzeTrace(vsockproof.TraceInput{Events: ev, RootNetNS: c, ChildNetNS: c})
	if err := v.Err(); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]struct {
		pids            []int
		shim, qemu, vfs int
	}{
		"positional only":     {[]int{100, 102}, 0, 0, 0},
		"shim qemu virtiofsd": {[]int{100, 102}, 100, 102, 110},
		"virtiofsd sandbox":   {nil, 100, 102, 111},
	} {
		if err := verifyTraceLineage(v, a.pids, a.shim, a.qemu, a.vfs); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, a := range map[string]struct {
		pids            []int
		shim, qemu, vfs int
	}{
		"strace positional":     {[]int{900}, 0, 0, 0},
		"unrelated positional":  {[]int{100, 4242}, 0, 0, 0},
		"private positional":    {[]int{111}, 0, 0, 0},
		"strace as shim":        {nil, 900, 102, 110},
		"qemu as shim":          {nil, 102, 0, 110},
		"private shim":          {nil, 111, 0, 0},
		"qemu not under shim":   {nil, 110, 102, 0},
		"private qemu":          {nil, 100, 111, 0},
		"virtiofsd not traced":  {nil, 100, 102, 4242},
		"virtiofsd is the shim": {nil, 100, 102, 100},
	} {
		if err := verifyTraceLineage(v, a.pids, a.shim, a.qemu, a.vfs); !errors.Is(err, vsockproof.ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestDedupPIDs(t *testing.T) {
	got, err := dedupPIDs([]string{"5", "7", "5"}, 0, 7, 9)
	if err != nil || len(got) != 3 || got[0] != 5 || got[1] != 7 || got[2] != 9 {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, a := range []string{"x", "0", "-3"} {
		if _, err := dedupPIDs([]string{a}); err == nil {
			t.Errorf("%q accepted", a)
		}
	}
}
