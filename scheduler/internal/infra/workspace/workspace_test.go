package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func newRoot(t *testing.T) *Root {
	return &Root{Dir: filepath.Join(t.TempDir(), "ws"), IsRAMFunc: func(string) (bool, error) { return true, nil }}
}

func write(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Workspaces are made, listed with their sizes, touched and removed; names are one safe path
// component.
func TestWorkspaces(t *testing.T) {
	r := newRoot(t)
	if l, err := r.List(); err != nil || len(l) != 0 {
		t.Fatalf("an absent root: %v %v", l, err)
	}
	for _, n := range []string{"app--demo", "app--demo.2"} {
		if err := r.Make(n); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(r.Path("app--demo"), "target", "big"), 64<<10)
	_ = os.Mkdir(filepath.Join(r.Dir, ".hidden"), 0o700)
	l, err := r.List()
	if err != nil || len(l) != 2 || l[0].Name != "app--demo" || l[0].Bytes < 64<<10 || l[1].Bytes >= l[0].Bytes {
		t.Fatalf("list: %+v %v", l, err)
	}
	if err := r.Touch("app--demo.2"); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove("app--demo"); err != nil {
		t.Fatal(err)
	}
	if l, _ := r.List(); len(l) != 1 {
		t.Errorf("after remove: %+v", l)
	}
	for _, bad := range []string{"..", "../x", "a/b", ".x", ""} {
		if r.Make(bad) == nil || r.Remove(bad) == nil {
			t.Errorf("%q accepted as a name", bad)
		}
	}
}

// Collect copies what the globs match with sizes and digests, and refuses a missing match, a
// link, a directory and the caps, leaving nothing behind.
func TestCollect(t *testing.T) {
	r := newRoot(t)
	_ = r.Make("w")
	ws := r.Path("w")
	write(t, filepath.Join(ws, "target", "release", "cli"), 10)
	write(t, filepath.Join(ws, "target", "release", "b.tar.zst"), 20)
	write(t, filepath.Join(t.TempDir(), "secret"), 5)
	dest := filepath.Join(t.TempDir(), "artifacts")
	req := domain.ArtifactRequest{Workspace: ws, Globs: []string{"target/release/cli", "target/release/*.tar.zst"}, Dest: dest, MaxFile: 100, MaxTotal: 100}
	got, err := r.Collect(req)
	if err != nil || len(got) != 2 || got[0].Name != "target/release/cli" || got[0].Bytes != 10 || len(got[0].SHA256) != 64 {
		t.Fatalf("collect: %+v %v", got, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "target", "release", "b.tar.zst")); len(b) != 20 {
		t.Error("the copy is wrong")
	}
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, outside, 5)
	_ = os.Symlink(outside, filepath.Join(ws, "target", "release", "link"))
	_ = os.Symlink(filepath.Dir(outside), filepath.Join(ws, "linkdir"))
	cases := map[string]domain.ArtifactRequest{
		"no match":     {Globs: []string{"target/release/nope"}},
		"link":         {Globs: []string{"target/release/link"}},
		"link on path": {Globs: []string{"linkdir/outside"}},
		"directory":    {Globs: []string{"target/release"}},
		"file cap":     {Globs: []string{"target/release/b.tar.zst"}, MaxFile: 19},
		"total cap":    {Globs: []string{"target/release/cli", "target/release/b.tar.zst"}, MaxTotal: 25},
	}
	for name, c := range cases {
		d := filepath.Join(t.TempDir(), "a")
		c.Workspace, c.Dest = ws, d
		if c.MaxFile == 0 {
			c.MaxFile = 100
		}
		if c.MaxTotal == 0 {
			c.MaxTotal = 100
		}
		if got, err := r.Collect(c); err == nil {
			t.Errorf("%s: collected %+v", name, got)
		}
		if name == "total cap" {
			if _, err := os.Stat(filepath.Join(d, "target", "release", "cli")); err == nil {
				t.Errorf("%s: the file copied before the refusal stayed", name)
			}
		}
	}
}
