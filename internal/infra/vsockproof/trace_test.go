// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"slices"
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

// With strace --decode-pids=pidns, a thread virtiofsd's PID-1 child (111,
// in its own PID namespace) clones returns its in-namespace id 2 while
// strace prefixes the thread's own lines with 112.
func TestTraceDecodedPIDNS(t *testing.T) {
	good := traceYGood + "111 clone3({flags=CLONE_VM|CLONE_THREAD, exit_signal=0}, 88) = 2 /* 112 in strace's PID NS */\n112 socket(AF_UNIX, SOCK_STREAM, 0) = 5<socket:[906]>\n"
	v := analyze(t, good)
	if err := v.Err(); err != nil || len(v.OutsideTree) != 0 {
		t.Fatalf("pidns thread refused: %v (%+v)", err, v)
	}
	if !slices.Contains(v.PrivateTasks, 112) {
		t.Fatalf("pidns thread not private: %v", v.PrivateTasks)
	}
	// Split across threads, the translation comes on the resumed half.
	split := traceYGood + "111 clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD <unfinished ...>\n112 socket(AF_UNIX, SOCK_STREAM, 0) = 5\n[pid   111] <... clone resumed>) = 2 /* 112 in strace's PID NS */\n"
	if v := analyze(t, split); v.Err() != nil {
		t.Fatalf("split pidns clone refused: %v", v.Err())
	}
	for name, extra := range map[string]string{
		"private pidns vsock":  "111 clone(child_stack=NULL, flags=SIGCHLD) = 2 /* 112 in strace's PID NS */\n112 socket(AF_VSOCK, SOCK_STREAM, 0) = 3\n",
		"private pidns vhost":  "111 clone(child_stack=NULL, flags=SIGCHLD) = 2 /* 112 in strace's PID NS */\n112 openat(AT_FDCWD</>, \"/dev/vhost-vsock\", O_RDWR) = 3</dev/vhost-vsock>\n",
		"private pidns setns":  "111 clone(child_stack=NULL, flags=SIGCHLD) = 2 /* 112 in strace's PID NS */\n112 setns(3<net:[4026533245]>, CLONE_NEWNET) = 0\n",
		"untranslated ns pid":  "111 clone(child_stack=NULL, flags=SIGCHLD) = 2\n112 socket(AF_UNIX, SOCK_STREAM, 0) = 3\n",
		"translated elsewhere": "555 clone(child_stack=NULL, flags=SIGCHLD) = 2 /* 556 in strace's PID NS */\n556 socket(AF_UNIX, SOCK_STREAM, 0) = 3\n",
	} {
		if v := analyze(t, traceYGood+extra); v.Err() == nil {
			t.Errorf("%s: accepted (%+v)", name, v)
		}
	}
}

const traceCPath = "/run/nexus/netns/vsockproof/traced01"

func analyzePath(t *testing.T, log, nsPath string) TraceVerdict {
	t.Helper()
	ev, err := ParseTrace(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	return AnalyzeTrace(TraceInput{Events: ev, RootNetNS: traceC, ChildNetNS: traceC, ChildNetNSPath: nsPath})
}

// strace -y prints an fd opened from a bind-mounted nsfs file as the path.
const pathSetns = "100 openat(AT_FDCWD</>, \"" + traceCPath + "\", O_RDONLY|O_CLOEXEC) = 19<" + traceCPath + ">\n" +
	"100 setns(19<" + traceCPath + ">, CLONE_NEWNET) = 0\n" +
	"102 setns(24<" + traceCPath + ">, CLONE_NEWNET) = 0\n"

func TestTraceVerifiedNSPath(t *testing.T) {
	kata := "100 mount(\"/run/kata-containers/shared/sandboxes/x/rw\", \"/run/kata-containers/shared/sandboxes/x/ro\", NULL, MS_BIND|MS_REC, NULL) = 0\n" +
		"100 mount(NULL, \"/\", NULL, MS_REC|MS_SLAVE, NULL) = 0\n" +
		"100 unlinkat(AT_FDCWD</run/kata-containers>, \"shared/x.sock\", 0) = 0\n" +
		"111 mount(\"/src\", \"/\", NULL, MS_BIND|MS_REC, NULL) = 0\n" +
		"111 umount2(\"/run\", MNT_DETACH) = 0\n"
	v := analyzePath(t, traceYGood+kata+pathSetns, traceCPath)
	if err := v.Err(); err != nil || len(v.AllowedSetns) != 3 {
		t.Fatalf("verified path setns refused: %v (%+v)", err, v)
	}
	if analyzePath(t, traceYGood+pathSetns, "").Err() == nil {
		t.Error("path setns accepted without a verified ChildNetNSPath")
	}
	for name, extra := range map[string]string{
		"foreign bind path":   "101 setns(23</run/netns/other>, CLONE_NEWNET) = 0\n",
		"deleted":             "101 setns(23<" + traceCPath + " (deleted)>, CLONE_NEWNET) = 0\n",
		"umount2":             "102 umount2(\"" + traceCPath + "\", MNT_DETACH) = 0\n",
		"umount parent":       "102 umount2(\"/run/nexus\", MNT_DETACH) = 0\n",
		"mount over":          "102 mount(\"/tmp/x\", \"" + traceCPath + "\", NULL, MS_BIND, NULL) = 0\n",
		"mount over dir":      "102 mount(\"tmpfs\", \"/run/nexus/netns\", \"tmpfs\", 0, NULL) = 0\n",
		"renameat":            "102 renameat(AT_FDCWD</>, \"/tmp/x\", 5</run/nexus/netns/vsockproof>, \"traced01\") = 0\n",
		"rename dir":          "102 rename(\"/run/nexus/netns/vsockproof\", \"/tmp/y\") = 0\n",
		"unlinkat":            "102 unlinkat(5</run/nexus/netns/vsockproof>, \"traced01\", 0) = 0\n",
		"symlinkat":           "102 symlinkat(\"/run/netns/x\", AT_FDCWD</run/nexus/netns>, \"vsockproof\") = 0\n",
		"move_mount":          "102 move_mount(7<anon_inode:[fsmount]>, \"\", AT_FDCWD</>, \"/run/nexus/netns/vsockproof/traced01\", MOVE_MOUNT_F_EMPTY_PATH) = 0\n",
		"unresolved unlink":   "102 unlinkat(5, \"traced01\", 0) = 0\n",
		"path from outside C": "100 clone(child_stack=NULL, flags=SIGCHLD) = 120\n120 setns(3<net:[1]>, CLONE_NEWNET) = 0\n120 setns(4<" + traceCPath + ">, CLONE_NEWNET) = 0\n",
	} {
		if v := analyzePath(t, traceYGood+pathSetns+extra, traceCPath); v.Err() == nil {
			t.Errorf("%s: accepted (%+v)", name, v)
		}
	}
}

// After a refused switch, the task no longer counts as in C.
func TestTraceRefusedSetnsLeavesC(t *testing.T) {
	v := analyze(t, traceYGood+"101 setns(23, CLONE_NEWNET) = 0\n101 socket(AF_VSOCK, SOCK_STREAM, 0) = 30\n")
	if len(v.VsockSockets) != 1 {
		t.Fatalf("vsock after refused setns counted: %+v", v)
	}
}

func TestTraceRootPIDFromEarliestSeq(t *testing.T) {
	ev, err := ParseTrace(strings.NewReader(traceYGood))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(ev)
	if v := AnalyzeTrace(TraceInput{Events: ev, RootNetNS: traceC, ChildNetNS: traceC}); v.RootPID != 100 || v.Err() != nil {
		t.Fatalf("root %d: %v", v.RootPID, v.Err())
	}
}
