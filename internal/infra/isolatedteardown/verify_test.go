// SPDX-License-Identifier: Apache-2.0

package isolatedteardown

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/procident"
)

type fakeCD struct {
	task, container, snapshot bool
	err                       error
}

func (f *fakeCD) TaskExists(context.Context, string, string) (bool, error) { return f.task, f.err }
func (f *fakeCD) ContainerExists(context.Context, string, string) (bool, error) {
	return f.container, f.err
}
func (f *fakeCD) SnapshotExists(context.Context, string, string) (bool, error) {
	return f.snapshot, f.err
}

type fakeListeners struct {
	n   int
	err error
}

func (f *fakeListeners) OpenListeners(context.Context, string) (int, error) { return f.n, f.err }

type fakeSysctls struct {
	child, mode string
	g2h         int
	err         error
}

func (f *fakeSysctls) Read() (string, string, int, error) { return f.child, f.mode, f.g2h, f.err }

type env struct {
	v         Verifier
	t         Target
	cd        *fakeCD
	listeners *fakeListeners
	sysctls   *fakeSysctls
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stat(start uint64) string {
	return fmt.Sprintf("42 (a) b (c)) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n", start)
}

const baseMounts = "22 1 0:21 / /proc rw shared:1 - proc proc rw\n"

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	write(t, filepath.Join(proc, "self", "mountinfo"), baseMounts)
	e := &env{
		cd:        &fakeCD{},
		listeners: &fakeListeners{},
		sysctls:   &fakeSysctls{child: "global", mode: "global", g2h: 1},
		t: Target{
			Namespace: "ns", ContainerID: "c", Snapshotter: "s", SnapshotKey: "k", SandboxGeneration: "g",
			Procs:      []ProcRef{{PID: 42, StartTime: 1000}, {PID: 43, StartTime: 1001}},
			NetNSPath:  filepath.Join(root, "netns", "g"),
			ScratchDir: filepath.Join(root, "scratch"),
		},
	}
	e.v = Verifier{ProcRoot: proc, CD: e.cd, Listeners: e.listeners, Sysctls: e.sysctls,
		ExitTimeout: 5 * time.Millisecond, ExitInterval: time.Millisecond}
	return e
}

// assertOnly checks that exactly the named check failed (none if name is empty).
func assertOnly(t *testing.T, r Report, name string) {
	t.Helper()
	if len(r.Checks) != 6 {
		t.Fatalf("got %d checks", len(r.Checks))
	}
	for _, c := range r.Checks {
		if c.OK != (c.Name != name) {
			t.Errorf("check %s: OK=%v detail=%q", c.Name, c.OK, c.Detail)
		}
	}
	if r.Verified != (name == "") {
		t.Errorf("Verified=%v", r.Verified)
	}
}

func TestVerify(t *testing.T) {
	boom := errors.New("boom")
	procStat := func(e *env) string { return filepath.Join(e.v.ProcRoot, "42", "stat") }
	cases := []struct {
		name  string
		fails string
		setup func(*testing.T, *env)
	}{
		{"clean", "", func(*testing.T, *env) {}},
		{"task", CheckContainerd, func(_ *testing.T, e *env) { e.cd.task = true }},
		{"container", CheckContainerd, func(_ *testing.T, e *env) { e.cd.container = true }},
		{"snapshot", CheckContainerd, func(_ *testing.T, e *env) { e.cd.snapshot = true }},
		{"containerd error", CheckContainerd, func(_ *testing.T, e *env) { e.cd.err = boom }},
		{"empty container id", CheckContainerd, func(_ *testing.T, e *env) { e.t.ContainerID = "" }},
		{"running", CheckProcesses, func(t *testing.T, e *env) { write(t, procStat(e), stat(1000)) }},
		{"pid reused", "", func(t *testing.T, e *env) { write(t, procStat(e), stat(2000)) }},
		{"malformed stat", CheckProcesses, func(t *testing.T, e *env) { write(t, procStat(e), "junk") }},
		{"unreadable stat", CheckProcesses, func(t *testing.T, e *env) {
			if err := os.MkdirAll(procStat(e), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"no procs", CheckProcesses, func(_ *testing.T, e *env) { e.t.Procs = nil }},
		{"bad proc root", CheckProcesses, func(t *testing.T, e *env) {
			e.v.MountInfoPath = filepath.Join(e.v.ProcRoot, "self", "mountinfo")
			e.v.ProcRoot = filepath.Join(t.TempDir(), "missing")
		}},
		{"netns mounted", CheckNetNS, func(t *testing.T, e *env) {
			write(t, e.v.ProcRoot+"/self/mountinfo", baseMounts+"30 1 0:4 net:[1] "+e.t.NetNSPath+" rw - nsfs nsfs rw\n")
		}},
		{"netns path left", CheckNetNS, func(t *testing.T, e *env) { write(t, e.t.NetNSPath, "") }},
		{"gate mounted", CheckNetNS, func(t *testing.T, e *env) {
			write(t, e.v.ProcRoot+"/self/mountinfo", baseMounts+"30 1 8:1 /usr/bin/nexus-isolated-gate "+e.t.NetNSPath+".gate/nexus-isolated-gate ro - ext4 src rw\n")
		}},
		{"gate path left", CheckNetNS, func(t *testing.T, e *env) { write(t, e.t.NetNSPath+".gate/nexus-isolated-gate", "") }},
		{"no mountinfo", CheckNetNS, func(_ *testing.T, e *env) { e.v.MountInfoPath = "/nonexistent/mountinfo" }},
		{"empty netns", CheckNetNS, func(_ *testing.T, e *env) { e.t.NetNSPath = "" }},
		{"listener", CheckListeners, func(_ *testing.T, e *env) { e.listeners.n = 1 }},
		{"listener error", CheckListeners, func(_ *testing.T, e *env) { e.listeners.err = boom }},
		{"empty generation", CheckListeners, func(_ *testing.T, e *env) { e.t.SandboxGeneration = "" }},
		{"scratch left", CheckScratch, func(t *testing.T, e *env) { write(t, filepath.Join(e.t.ScratchDir, "f"), "") }},
		{"empty scratch", CheckScratch, func(_ *testing.T, e *env) { e.t.ScratchDir = "" }},
		{"g2h drift", CheckSysctls, func(_ *testing.T, e *env) { e.sysctls.g2h = 0 }},
		{"ns_mode drift", CheckSysctls, func(_ *testing.T, e *env) { e.sysctls.mode = "local" }},
		{"child_ns_mode drift", CheckSysctls, func(_ *testing.T, e *env) { e.sysctls.child = "local" }},
		{"sysctl error", CheckSysctls, func(_ *testing.T, e *env) { e.sysctls.err = boom }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			tc.setup(t, e)
			assertOnly(t, e.v.Verify(context.Background(), e.t), tc.fails)
		})
	}
}

func TestParseStartTime(t *testing.T) {
	if n, err := procident.ParseStartTime(stat(12345)); err != nil || n != 12345 {
		t.Fatalf("got %d, %v", n, err)
	}
	for _, s := range []string{"", "1 (x) S 1", "no parens"} {
		if _, err := procident.ParseStartTime(s); err == nil {
			t.Errorf("%q: want error", s)
		}
	}
}

func TestHostSysctlsAdapter(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sys", "net", "vsock")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"ns_mode": "global\n", "child_ns_mode": "global\n", "g2h_fallback": "1\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	child, ns, g2h, err := HostSysctls{ProcRoot: root}.Read()
	if err != nil || child != "global" || ns != "global" || g2h != 1 {
		t.Fatalf("read %q %q %d %v", child, ns, g2h, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "g2h_fallback"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := (HostSysctls{ProcRoot: root}).Read(); err == nil {
		t.Fatal("malformed g2h_fallback accepted")
	}
}

func TestMarkerScan(t *testing.T) {
	proc := t.TempDir()
	write(t, filepath.Join(proc, "self", "stat"), stat(1))
	write(t, filepath.Join(proc, "10", "cmdline"), "qemu\x00-name\x00sandbox-nexus-iso-g-10\x00")
	v := Verifier{ProcRoot: proc}
	if err := v.checkProcesses(nil, nil); err == nil {
		t.Fatal("no procs and no markers passed")
	}
	if err := v.checkProcesses(nil, []string{"nexus-iso-g-1"}); err != nil {
		t.Fatalf("g-10 matched g-1: %v", err)
	}
	write(t, filepath.Join(proc, "11", "cmdline"), "qemu\x00-name\x00sandbox-nexus-iso-g-1\x00")
	if err := v.checkProcesses(nil, []string{"nexus-iso-g-1"}); err == nil {
		t.Fatal("live process naming the marker passed")
	}
	write(t, filepath.Join(proc, "12", "cmdline"), "virtiofsd\x00--socket-path=/run/vc/vm/nexus-iso-g-2/vhost-fs.sock\x00")
	if err := v.checkProcesses(nil, []string{"nexus-iso-g-2"}); err == nil {
		t.Fatal("marker followed by / not matched")
	}
}

// virtiofsd may outlive containerd's delete for a moment. Until the deadline that is no failure.
func TestProcessExitWithinGrace(t *testing.T) {
	const marker = "nexus-iso-g-1"
	for name, verify := range map[string]func(Verifier, Target) Report{
		"Verify":              func(v Verifier, t Target) Report { return v.Verify(context.Background(), t) },
		"VerifyContainerGone": func(v Verifier, t Target) Report { return v.VerifyContainerGone(context.Background(), t) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.v.ExitTimeout = time.Minute
			e.t.Markers = []string{marker}
			dir := filepath.Join(e.v.ProcRoot, "42")
			write(t, filepath.Join(dir, "stat"), stat(1000))
			write(t, filepath.Join(dir, "cmdline"), "virtiofsd\x00--socket-path=/run/vc/vm/"+marker+"/vhost-fs.sock\x00")
			if err := e.v.checkProcesses(e.t.Procs, e.t.Markers); err == nil {
				t.Fatal("the process is not running")
			}
			gone := make(chan error, 1)
			time.AfterFunc(20*time.Millisecond, func() { gone <- os.RemoveAll(dir) })
			r := verify(e.v, e.t)
			if err := <-gone; err != nil {
				t.Fatal(err)
			}
			if !r.Verified {
				t.Fatalf("%+v", r)
			}
		})
	}
}

// The separate verifier gets the same grace, and its last answer counts.
func TestHostVerifierWithinGrace(t *testing.T) {
	e := newEnv(t)
	e.v.ExitTimeout = time.Minute
	calls := 0
	e.v.Host = func(context.Context, Target) error {
		if calls++; calls < 3 {
			return errors.New("pid 43: still running")
		}
		return nil
	}
	assertOnly(t, e.v.Verify(context.Background(), e.t), "")
	if calls != 3 {
		t.Fatalf("%d calls", calls)
	}
}

func TestProcessAlivePastDeadline(t *testing.T) {
	e := newEnv(t)
	hosts := 0
	e.v.Host = func(context.Context, Target) error { hosts++; return nil }
	write(t, filepath.Join(e.v.ProcRoot, "42", "stat"), stat(1000))
	r := e.v.Verify(context.Background(), e.t)
	assertOnly(t, r, CheckProcesses)
	if d := r.Checks[1].Detail; d != "pid 42: still running" || hosts != 1 {
		t.Fatalf("detail %q, %d host checks", d, hosts)
	}
	// A context that has ended is not waited on, whatever the timeout.
	e.v.ExitTimeout, e.v.ExitInterval = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assertOnly(t, e.v.Verify(ctx, e.t), CheckProcesses)
}
