package machine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
)

func write(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func movers(t *testing.T) map[string]domain.ModelMover {
	t.Helper()
	sh, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	fk, err := NewFake(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]domain.ModelMover{"shell": sh, "fake": fk}
}

func names(es []domain.TierEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Rel)
	}
	return out
}

// The shell machine and the fake do the same: the units, a copy under a temporary name, the
// check, a rename that never replaces, and a removal that takes the empty parents.
func TestModelMoverParity(t *testing.T) {
	ctx := context.Background()
	for name, mv := range movers(t) {
		t.Run(name, func(t *testing.T) {
			fast, cold := t.TempDir(), t.TempDir()
			write(t, fast, "fam/q4/a.gguf", "aaaa")
			write(t, fast, "fam/q4/sub/b.bin", "bb")
			write(t, fast, "fam/q8/c.gguf", "cccccc")
			write(t, fast, "lone file.rad", "12345")
			write(t, fast, ".cache/x", "hidden")
			if err := os.MkdirAll(filepath.Join(fast, "empty"), 0o755); err != nil {
				t.Fatal(err)
			}

			u1, err := mv.Units(ctx, fast, 1)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(names(u1), "|"); got != ".cache|empty|fam|lone file.rad" {
				t.Errorf("depth 1: %s", got)
			}
			sizes := map[string]int64{}
			for _, e := range u1 {
				sizes[e.Rel] = e.Bytes
			}
			if sizes["fam"] != 12 || sizes["lone file.rad"] != 5 {
				t.Errorf("sizes: %v", sizes)
			}
			u2, err := mv.Units(ctx, fast, 2)
			if err != nil {
				t.Fatal(err)
			}
			// at depth 2 a file at depth 1 is a unit, a directory at depth 1 with no entries is not
			if got := strings.Join(names(u2), "|"); got != ".cache/x|fam/q4|fam/q8|lone file.rad" {
				t.Errorf("depth 2: %s", got)
			}

			// copy to a temporary name; a leftover of an earlier try does not matter
			write(t, cold, "fam/q4"+domain.TierSuffixTmp+"/stale", "old")
			if err := mv.Copy(ctx, fast, cold, "fam/q4"); err != nil {
				t.Fatal(err)
			}
			tmp := filepath.Join(cold, "fam", "q4"+domain.TierSuffixTmp)
			if _, err := os.Stat(filepath.Join(tmp, "stale")); err == nil {
				t.Error("the leftover was kept")
			}
			if _, err := os.Stat(filepath.Join(cold, "fam", "q4")); err == nil {
				t.Error("the copy touched the final name")
			}
			ms, err := mv.Manifest(ctx, filepath.Join(fast, "fam", "q4"))
			if err != nil {
				t.Fatal(err)
			}
			mt, err := mv.Manifest(ctx, tmp)
			if err != nil {
				t.Fatal(err)
			}
			if ms != mt || !strings.Contains(ms, "a.gguf\t4\t") || !strings.Contains(ms, "sub/b.bin\t2\t") {
				t.Errorf("manifests: %q vs %q", ms, mt)
			}
			// one changed byte makes the manifests differ
			write(t, tmp, "a.gguf", "aaab")
			if mt2, _ := mv.Manifest(ctx, tmp); mt2 == ms {
				t.Error("a changed byte went unseen")
			}
			// a size change too, a file unit has the path "."
			lone, err := mv.Manifest(ctx, filepath.Join(fast, "lone file.rad"))
			if err != nil || !strings.HasPrefix(lone, ".\t5\t") {
				t.Errorf("file manifest %q %v", lone, err)
			}
			if _, err := mv.Manifest(ctx, filepath.Join(fast, "nope")); err == nil {
				t.Error("a missing path has a manifest")
			}

			// rename never replaces
			final := filepath.Join(cold, "fam", "q4")
			if err := mv.Rename(ctx, tmp, final); err != nil {
				t.Fatal(err)
			}
			write(t, cold, "other/x", "x")
			if err := mv.Rename(ctx, filepath.Join(cold, "other"), final); err == nil {
				t.Error("a rename replaced a directory")
			}
			if _, err := os.Stat(filepath.Join(final, "a.gguf")); err != nil {
				t.Errorf("the target was replaced: %v", err)
			}

			// size
			if n, err := mv.Size(ctx, final); err != nil || n != 6 {
				t.Errorf("size %d %v", n, err)
			}
			if n, err := mv.Size(ctx, filepath.Join(cold, "not there")); err != nil || n != 0 {
				t.Errorf("missing size %d %v", n, err)
			}

			// remove takes the parents that are left empty, never the root
			if err := mv.Remove(ctx, fast, "fam/q4"); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(fast, "fam", "q8")); err != nil {
				t.Errorf("the sibling is gone: %v", err)
			}
			if err := mv.Remove(ctx, fast, "fam/q8"); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(fast, "fam")); err == nil {
				t.Error("the empty parent stayed")
			}
			if _, err := os.Stat(fast); err != nil {
				t.Errorf("the root went: %v", err)
			}
		})
	}
}

// Paths that could be read as something else are refused before anything runs.
func TestModelMoverRefusesBadPaths(t *testing.T) {
	ctx := context.Background()
	for name, mv := range movers(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := mv.Units(ctx, "relative", 1); err == nil {
				t.Error("relative root")
			}
			if _, err := mv.Units(ctx, dir, 0); err == nil {
				t.Error("depth 0")
			}
			for _, rel := range []string{"", "../x", "/abs", "a/../b", "a\nb"} {
				if err := mv.Copy(ctx, dir, dir, rel); err == nil {
					t.Errorf("copy %q", rel)
				}
				if err := mv.Remove(ctx, dir, rel); err == nil {
					t.Errorf("remove %q", rel)
				}
			}
			if err := mv.Rename(ctx, "a", "/b"); err == nil {
				t.Error("relative rename")
			}
		})
	}
}

func TestParseUnits(t *testing.T) {
	out := "1\td\t1700000000.5\t4096\tfam\x00" +
		"2\td\t1700000001.0\t4096\tfam/q4\x00" +
		"2\tf\t1700000002.0\t7\tfam/readme\x00" +
		"1\tf\t1700000003.0\t9\tbad\nname\x00" + // a newline in a name: left out
		"1\tf\t1700000004.0\t5\tlone\x00" +
		"@@du\x0010\t/r\x0030\t/r/fam\x0020\t/r/fam/q4\x00"
	got, err := parseUnits([]byte(out), "/r", 2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names(got), "|") != "fam/q4|fam/readme|lone" {
		t.Fatalf("units: %v", names(got))
	}
	if got[0].Bytes != 20 || !got[0].Dir || got[1].Bytes != 7 || got[2].Bytes != 5 || got[2].Mtime.Unix() != 1700000004 {
		t.Errorf("entries: %+v", got)
	}
	for _, bad := range []string{"x\x00", "1\td\tnot\t1\tn\x00", "1\td\t1.0\t-1\tn\x00"} {
		if _, err := parseUnits([]byte(bad), "/r", 1); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestTierScriptsQuoteEveryPath(t *testing.T) {
	root, rel := "/mnt/it's here", "fam/a b;touch x"
	for what, script := range map[string]string{
		"units":    unitsScript(root, 2),
		"copy":     copyScript(root+"/"+rel, root+"/"+rel+domain.TierSuffixTmp),
		"manifest": manifestScript(root + "/" + rel),
		"rename":   renameScript(root+"/a", root+"/b"),
		"remove":   removeScript(root, rel),
	} {
		if !strings.Contains(script, `'/mnt/it'\''s here`) {
			t.Errorf("%s: the root is not quoted: %s", what, script)
		}
	}
	if s := removeScript(root, rel); !strings.Contains(s, `'fam/a b;touch x'`) {
		t.Errorf("remove: %s", s)
	}
}

// A fake volume with a directory is filled by the files under it.
func TestFakeFreeFromADirectory(t *testing.T) {
	fm, err := NewFake(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write(t, dir, "m/w.bin", "0123456789")
	if err := os.WriteFile(filepath.Join(fm.root, "disk_free.json"), []byte(`{"/v":{"size_bytes":100,"dir":"`+dir+`"},"/gone":{"not_mounted":true,"dir":"`+dir+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := fm.Free(context.Background(), []string{"/v", "/gone", "/other"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].UsedBytes != 10 || got[0].FreeBytes != 90 || got[0].SizeBytes != 100 || !got[1].NotMounted || got[2].Error == "" {
		t.Errorf("free: %+v", got)
	}
}
