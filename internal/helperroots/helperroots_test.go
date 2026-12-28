// SPDX-License-Identifier: Apache-2.0
package helperroots

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func noEnv(string) string { return "" }

func testRoots(t *testing.T, kind Kind, system ...string) *Roots {
	t.Helper()
	r, err := LoadWith(Options{Kind: kind, UID: uint32(os.Getuid()), Getenv: noEnv, System: system})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOpenBeneathRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	if err := os.MkdirAll(filepath.Join(root, "drives", "d1"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := testRoots(t, Storage, root)
	for _, p := range []string{root, filepath.Join(root, "drives"), filepath.Join(root, "drives", "d1")} {
		fd, err := r.Open(p, unix.O_PATH|unix.O_DIRECTORY, false)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		_ = unix.Close(fd)
	}
}

func TestOpenRefusesOutsideAndSymlinks(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "nexus")
	home := filepath.Join(base, "home") // stands in for a non-Nexus directory such as /home
	for _, d := range []string{root, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(home, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(root, "sub", "link")); err != nil {
		t.Fatal(err)
	}
	r := testRoots(t, Storage, root)
	for name, p := range map[string]string{
		"outside":           home,
		"sibling prefix":    root + "x",
		"parent":            base,
		"dotdot":            root + "/../home",
		"relative":          "nexus/x",
		"symlink":           filepath.Join(root, "escape"),
		"nested symlink":    filepath.Join(root, "sub", "link"),
		"through a symlink": filepath.Join(root, "escape", "x"),
		"filesystem root":   "/",
	} {
		fd, err := r.Open(p, unix.O_PATH|unix.O_DIRECTORY, false)
		if err == nil {
			_ = unix.Close(fd)
			t.Errorf("%s (%s): want refusal", name, p)
		}
	}
	if _, err := r.Open(home, unix.O_PATH, false); !errors.Is(err, ErrOutside) {
		t.Errorf("outside: err = %v, want ErrOutside", err)
	}
	if _, _, err := r.OpenParent(filepath.Join(home, "x")); !errors.Is(err, ErrOutside) {
		t.Errorf("OpenParent outside: err = %v", err)
	}
}

func TestRootThatIsASymlinkIsRefused(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "nexus")
	if err := os.Symlink(filepath.Join(base, "real"), link); err != nil {
		t.Fatal(err)
	}
	r := testRoots(t, Storage, link)
	if fd, err := r.Open(link, unix.O_PATH, false); err == nil {
		_ = unix.Close(fd)
		t.Fatal("root replaced by a symlink: want refusal")
	}
}

func TestUserRootsMustBeOwnedByTheCaller(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	if err := os.MkdirAll(filepath.Join(state, "nexus", "drives"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		if k == "XDG_STATE_HOME" {
			return state
		}
		return ""
	}
	p := filepath.Join(state, "nexus", "drives")
	own, err := LoadWith(Options{UID: uint32(os.Getuid()), Getenv: env, System: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	fd, err := own.Open(p, unix.O_PATH, false)
	if err != nil {
		t.Fatalf("own state dir: %v", err)
	}
	_ = unix.Close(fd)

	other, err := LoadWith(Options{UID: uint32(os.Getuid()) + 1, Getenv: env, System: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if fd, err := other.Open(p, unix.O_PATH, false); err == nil {
		_ = unix.Close(fd)
		t.Fatal("another user's nexus dir: want refusal")
	}

	if err := os.Chmod(filepath.Join(state, "nexus"), 0o770); err != nil {
		t.Fatal(err)
	}
	if fd, err := own.Open(p, unix.O_PATH, false); err == nil {
		_ = unix.Close(fd)
		t.Fatal("group-writable user root: want refusal")
	}
}

func TestUserDefaultsNeverBareHome(t *testing.T) {
	r, err := LoadWith(Options{UID: 1000, Home: "/home/u", Getenv: func(k string) string {
		return map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000", "XDG_STATE_HOME": "relative"}[k]
	}, System: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, root := range r.List() {
		got = append(got, root.Path)
		if !strings.HasSuffix(root.Path, "/nexus") {
			t.Errorf("root %s is not a nexus directory", root.Path)
		}
	}
	want := "/home/u/.local/share/nexus /home/u/.local/state/nexus /run/user/1000/nexus"
	if strings.Join(got, " ") != want {
		t.Errorf("roots = %q, want %q", got, want)
	}
	n, err := LoadWith(Options{Kind: NetNS, UID: 1000, Home: "/home/u", Getenv: func(k string) string {
		return map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}[k]
	}})
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	for _, root := range n.List() {
		got = append(got, root.Path)
	}
	if want := "/run/nexus/netns /run/user/1000/nexus/netns /tmp/nexus-netns-1000"; strings.Join(got, " ") != want {
		t.Errorf("netns roots = %q, want %q", got, want)
	}
}

func writeAllowlist(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "helper-roots")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAllowlist(t *testing.T) {
	me := uint32(os.Getuid())
	p := writeAllowlist(t, "# operator roots\n/srv/nexus-drives\nnetns /run/other-netns\n\n", 0o644)
	r, err := LoadWith(Options{AllowlistPath: p, AllowlistOwner: me, UID: me, Getenv: noEnv, System: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if l := r.List(); len(l) != 1 || l[0].Path != "/srv/nexus-drives" {
		t.Errorf("storage roots = %+v", l)
	}
	n, err := LoadWith(Options{Kind: NetNS, AllowlistPath: p, AllowlistOwner: me, UID: me, Getenv: noEnv, System: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if l := n.List(); len(l) < 1 || l[0].Path != "/run/other-netns" {
		t.Errorf("netns roots = %+v", l)
	}
	missing := filepath.Join(t.TempDir(), "none", "helper-roots")
	if _, err := LoadWith(Options{AllowlistPath: missing, UID: me, Getenv: noEnv}); err != nil {
		t.Errorf("missing allowlist: %v", err)
	}
}

func TestAllowlistFailsClosed(t *testing.T) {
	me := uint32(os.Getuid())
	load := func(p string, owner uint32) error {
		_, err := LoadWith(Options{AllowlistPath: p, AllowlistOwner: owner, UID: me, Getenv: noEnv})
		return err
	}
	if err := load(writeAllowlist(t, "/srv/x\n", 0o664), me); err == nil {
		t.Error("group-writable allowlist: want refusal")
	}
	if err := load(writeAllowlist(t, "/srv/x\n", 0o646), me); err == nil {
		t.Error("world-writable allowlist: want refusal")
	}
	if err := load(writeAllowlist(t, "/srv/x\n", 0o644), me+1); err == nil {
		t.Error("allowlist not owned by root: want refusal")
	}
	if err := load(writeAllowlist(t, "/\n", 0o644), me); err == nil {
		t.Error("allowlist naming /: want refusal")
	}
	if err := load(writeAllowlist(t, "relative/x\n", 0o644), me); err == nil {
		t.Error("relative root: want refusal")
	}
	real := writeAllowlist(t, "/srv/x\n", 0o644)
	link := filepath.Join(filepath.Dir(real), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := load(link, me); err == nil {
		t.Error("symlinked allowlist: want refusal")
	}
	gw := writeAllowlist(t, "/srv/x\n", 0o644)
	if err := os.Chmod(filepath.Dir(gw), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := load(gw, me); err == nil {
		t.Error("group-writable allowlist directory: want refusal")
	}
}
