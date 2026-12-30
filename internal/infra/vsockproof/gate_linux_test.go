// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

const gateChildEnv = "NEXUS_TEST_GATE_CHILD"

// TestBindGate makes the real mounts, in a user and mount namespace of its own.
func TestBindGate(t *testing.T) {
	if os.Getenv(gateChildEnv) != "" {
		testBindGate(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBindGate$", "-test.v")
	cmd.Env = append(os.Environ(), gateChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) || strings.Contains(string(out), "cannot mount here") {
		t.Skipf("no unprivileged user namespaces: %v\n%s", err, out)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func testBindGate(t *testing.T) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Skipf("cannot mount here: %v", err)
	}
	base := t.TempDir()
	gate, root := filepath.Join(base, GateName), filepath.Join(base, "isolated")
	if err := errors.Join(os.WriteFile(gate, []byte("pinned"), 0o755), os.Mkdir(root, 0o700)); err != nil {
		t.Fatal(err)
	}
	hr, err := helperroots.LoadWith(helperroots.Options{Kind: helperroots.NetNS, AllowlistPath: filepath.Join(base, "none"),
		UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{base}})
	if err != nil {
		t.Fatal(err)
	}
	r := Roots{NetNS: root, Confine: hr, OwnerOnly: true}
	path, err := r.BindGate("g-1", gate)
	if err != nil {
		t.Fatal(err)
	}
	if path != root+"/g-1.gate/"+GateName {
		t.Fatal(path)
	}
	if err := VerifyGateBind(path, gate); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o755); !errors.Is(err, unix.EROFS) {
		t.Fatalf("write through the gate mount: %v", err)
	}
	// What virtiofsd's namespace shows for it is what the verifier proves: the pinned file itself.
	ms, err := parseMountinfo("/proc/self/mountinfo", "self")
	if err != nil {
		t.Fatal(err)
	}
	dev, froot, ok := hostSubtree(ms, gate)
	i := slices.IndexFunc(ms, func(m mountEntry) bool { return m.point == path })
	if !ok || i < 0 || !ms[i].ro || ms[i].dev != dev || ms[i].root != froot {
		t.Fatalf("mounts %+v", ms)
	}
	// A bind of the read-only mount, as Kata makes one, stays read-only.
	again := filepath.Join(base, "again")
	if err := errors.Join(os.WriteFile(again, nil, 0o600), unix.Mount(path, again, "", unix.MS_BIND, "")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(again, []byte("x"), 0o755); !errors.Is(err, unix.EROFS) {
		t.Fatalf("write through a bind of the gate mount: %v", err)
	}
	if err := unix.Unmount(again, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BindGate("g-1", gate); err == nil {
		t.Fatal("bound the gate of a generation twice")
	}
	if gens, err := r.Orphans(nil); err != nil || !slices.Equal(gens, []string{"g-1"}) {
		t.Fatal(gens, err)
	}
	for range 2 { // idempotent
		if err := r.Teardown("g-1"); err != nil {
			t.Fatal(err)
		}
	}
	if ents, err := os.ReadDir(root); err != nil || len(ents) != 0 {
		t.Fatal(ents, err)
	}
	if b, err := os.ReadFile(gate); err != nil || string(b) != "pinned" {
		t.Fatalf("pinned gate is %q, %v", b, err)
	}

	link := filepath.Join(base, "l", GateName)
	if err := errors.Join(os.Mkdir(filepath.Dir(link), 0o755), os.Symlink(gate, link)); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{"symlink": link, "missing": base + "/x/" + GateName, "other name": again, "relative": GateName} {
		if _, err := r.BindGate("g-2", src); err == nil {
			t.Errorf("%s: bound", name)
		}
	}
	if _, err := r.bindGate("g-2", gate, 12345); !errors.Is(err, ErrRefused) {
		t.Errorf("gate of another owner: %v", err)
	}
	if err := os.Chmod(gate, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BindGate("g-2", gate); !errors.Is(err, ErrRefused) {
		t.Errorf("group-writable gate: %v", err)
	}
	if ents, err := os.ReadDir(root); err != nil || len(ents) != 0 {
		t.Fatal(ents, err)
	}
}

// A plain file at the mount path, or a mount of another file, is not a gate mount.
func TestVerifyGateBindRefusesWritable(t *testing.T) {
	d := t.TempDir()
	gate := filepath.Join(d, GateName)
	copied := filepath.Join(d, "g-1.gate", GateName)
	if err := errors.Join(os.WriteFile(gate, []byte("x"), 0o555), os.Mkdir(filepath.Dir(copied), 0o700), os.WriteFile(copied, []byte("x"), 0o555)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{gate, copied} {
		if err := VerifyGateBind(p, gate); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestOwnedDirPath(t *testing.T) {
	d := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if p, err := OwnedDirPath(f); err != nil || p != d {
		t.Fatal(p, err)
	}
	if err := errors.Join(os.Rename(d, d+"2"), os.Mkdir(d, 0o700)); err != nil {
		t.Fatal(err)
	}
	if p, err := OwnedDirPath(f); err != nil || p != d+"2" { // the directory, not the name it had
		t.Fatal(p, err)
	}
	if err := os.Remove(d + "2"); err != nil {
		t.Fatal(err)
	}
	if _, err := OwnedDirPath(f); !errors.Is(err, ErrRefused) {
		t.Fatalf("removed: %v", err)
	}
	if n, err := os.Open(os.DevNull); err != nil {
		t.Fatal(err)
	} else if _, err := OwnedDirPath(n); !errors.Is(err, ErrRefused) {
		t.Fatalf("device: %v", err)
	}
}
