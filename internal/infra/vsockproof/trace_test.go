// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"strings"
	"testing"
)

const traceC = "net:[4026533245]"

func analyze(t *testing.T, log string) TraceVerdict {
	t.Helper()
	ev, err := ParseTrace(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	return AnalyzeTrace(TraceInput{Events: ev, RootNetNS: traceC, ChildNetNS: traceC})
}

// A realistic strace -f -y log: the shim (100) spawns a thread (101) that
// does a C -> C setns, QEMU (102) whose clone line is printed after its
// first events, a grandchild (103) cloned while QEMU's clone was still
// unfinished, and virtiofsd (110) whose sandbox (111) unshares a private
// netns and PID namespace.
const traceYGood = `100 socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 5<socket:[900]>
100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, child_tid=0x7f, parent_tid=0x7f, exit_signal=0, stack=0x7f, stack_size=0x1000, tls=0x7f}, 88) = 101
101 openat(AT_FDCWD</>, "/run/netns/gen", O_RDONLY|O_CLOEXEC) = 19<net:[4026533245]>
101 setns(19<net:[4026533245]>, CLONE_NEWNET) = 0
101 socket(AF_VSOCK, SOCK_STREAM|SOCK_CLOEXEC, 0) = 20<socket:[901]>
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD <unfinished ...>
102 openat(AT_FDCWD</>, "/dev/vhost-vsock", O_RDWR|O_CLOEXEC) = 17</dev/vhost-vsock>
102 clone3({flags=CLONE_VM|CLONE_THREAD, exit_signal=0}, 88 <unfinished ...>
103 socket(AF_UNIX, SOCK_STREAM, 0) = 3<socket:[902]>
[pid   100] <... clone resumed>) = 102
[pid   102] <... clone3 resumed>) = 103
103 openat(5</dev>, "vhost-vsock", O_RDWR) = 21</dev/vhost-vsock>
102 setns(22<mnt:[4026531841]>, CLONE_NEWNS) = 0
100 clone(child_stack=NULL, flags=SIGCHLD) = 110
110 clone(child_stack=NULL, flags=CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET|SIGCHLD) = 111
111 unshare(CLONE_NEWNS) = 0
111 socket(AF_UNIX, SOCK_STREAM, 0) = 4<socket:[903]>
110 unshare(CLONE_NEWNET) = 0
`

func TestTraceGraphAndNetNS(t *testing.T) {
	v := analyze(t, traceYGood)
	if err := v.Err(); err != nil || !v.OpenedInChild {
		t.Fatalf("good trace refused: %v (%+v)", err, v)
	}
	if len(v.VhostOpeners) != 2 || len(v.VsockSockets) != 1 || len(v.AllowedSetns) != 1 || len(v.OutsideTree) != 0 {
		t.Fatalf("verdict %+v", v)
	}
	if len(v.PrivateTasks) != 2 || v.PrivateTasks[0] != 110 || v.PrivateTasks[1] != 111 {
		t.Fatalf("private tasks %v", v.PrivateTasks)
	}
}

func TestTraceNegativeFixtures(t *testing.T) {
	for name, extra := range map[string]string{
		"foreign setns":        "101 setns(23<net:[4026531840]>, CLONE_NEWNET) = 0\n",
		"foreign setns 0":      "101 setns(23<net:[4026531840]>, 0) = 0\n",
		"unresolved setns":     "101 setns(23, CLONE_NEWNET) = 0\n",
		"unresolved setns 0":   "101 setns(23, 0) = 0\n",
		"setns 0 non-net path": "101 setns(23</tmp/x>, 0) = 0\n",
		"pidfd net setns":      "101 setns(23<anon_inode:[pidfd]>, CLONE_NEWNET|CLONE_NEWNS) = 0\n",
		"private vhost":        "111 openat(AT_FDCWD</>, \"/dev/vhost-vsock\", O_RDWR) = 9</dev/vhost-vsock>\n",
		"private vhost rel":    "111 openat(5</dev>, \"vhost-vsock\", O_RDWR) = 9</dev/vhost-vsock>\n",
		"private vsock":        "111 socket(AF_VSOCK, SOCK_STREAM, 0) = 9<socket:[1]>\n",
		"private vsock num":    "110 socket(40, SOCK_STREAM, 0) = 9<socket:[1]>\n",
		"private setns to C":   "111 setns(9<net:[4026533245]>, CLONE_NEWNET) = 0\n",
		"private child vsock":  "111 clone(child_stack=NULL, flags=SIGCHLD) = 112\n112 socket(AF_VSOCK, SOCK_STREAM, 0) = 3\n",
		"unknown opener":       "555 openat(AT_FDCWD, \"/dev/vhost-vsock\", O_RDWR) = 9\n",
		"unknown event":        "555 socket(AF_UNIX, SOCK_STREAM, 0) = 9\n",
		"orphan clone":         "555 clone(child_stack=NULL, flags=SIGCHLD) = 556\n556 socket(AF_VSOCK, SOCK_STREAM, 0) = 3\n",
	} {
		if v := analyze(t, traceYGood+extra); v.Err() == nil {
			t.Errorf("%s: accepted (%+v)", name, v)
		}
	}
	// A task that left C through a foreign setns can't come back to make
	// vsock fds that count.
	if analyze(t, traceYGood+"101 setns(23<net:[1]>, CLONE_NEWNET) = 0\n101 setns(19<net:[4026533245]>, CLONE_NEWNET) = 0\n").Err() == nil {
		t.Error("foreign round trip accepted")
	}
}

func TestTracePIDReuse(t *testing.T) {
	// 104 exits and its pid is reused by virtiofsd's private child; the
	// reused pid is private, the first one was in C.
	log := traceYGood + `100 clone(child_stack=NULL, flags=SIGCHLD) = 104
104 socket(AF_VSOCK, SOCK_STREAM, 0) = 3<socket:[904]>
110 clone(child_stack=NULL, flags=SIGCHLD) = 104
104 socket(AF_UNIX, SOCK_STREAM, 0) = 3<socket:[905]>
`
	if v := analyze(t, log); v.Err() != nil || len(v.VsockSockets) != 2 {
		t.Fatalf("reuse refused: %v (%+v)", v.Err(), v)
	}
	if analyze(t, log+"104 socket(AF_VSOCK, SOCK_STREAM, 0) = 4\n").Err() == nil {
		t.Fatal("reused private pid's vsock socket accepted")
	}
}
