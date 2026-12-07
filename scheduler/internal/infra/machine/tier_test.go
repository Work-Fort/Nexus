package machine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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

func movers(t *testing.T) map[string]domain.Machine {
	t.Helper()
	sh, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	fk, err := NewFake(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]domain.Machine{"shell": sh, "fake": fk}
}

func relsOf(fs []domain.TierFile) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rel)
	}
	return strings.Join(out, "|")
}

func sumMap(sums []domain.TierSum) map[string]domain.TierSum {
	m := map[string]domain.TierSum{}
	for _, s := range sums {
		m[s.Rel] = s
	}
	return m
}

// The shell machine and the fake do the same: the listing, a copy under a temporary name that
// makes the sums while it reads the source once, the check, a rename that never replaces, a
// removal that takes the empty parents.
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
			write(t, fast, "fam/.cache/y", "hidden")
			if err := os.Symlink("a.gguf", filepath.Join(fast, "fam/q4/alias")); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(fast, "empty"), 0o755); err != nil {
				t.Fatal(err)
			}

			fs, err := mv.Files(ctx, fast)
			if err != nil {
				t.Fatal(err)
			}
			if got := relsOf(fs); got != "fam/q4/a.gguf|fam/q4/alias|fam/q4/sub/b.bin|fam/q8/c.gguf|lone file.rad" {
				t.Errorf("files: %s", got)
			}
			for _, f := range fs {
				if f.Rel == "fam/q4/alias" && (f.Link != "a.gguf" || f.Size != 0) || f.Rel == "lone file.rad" && f.Size != 5 || f.Mtime.IsZero() {
					t.Errorf("file %+v", f)
				}
			}
			if _, err := mv.Files(ctx, filepath.Join(fast, "nope")); err == nil {
				t.Error("a missing root was listed")
			}

			// copy to temporary names; a leftover of an earlier try does not matter
			rels := []string{"fam/q4/a.gguf", "fam/q4/alias", "fam/q4/sub/b.bin"}
			write(t, cold, "fam/q4/a.gguf"+domain.TierSuffixTmp, "stale and longer")
			sums, err := mv.Copy(ctx, domain.CopyRequest{SrcRoot: fast, DstRoot: cold, Rels: rels, Hash: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(cold, "fam/q4/a.gguf")); err == nil {
				t.Error("the copy touched the final name")
			}
			want, err := mv.Sums(ctx, fast, rels)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(sumMap(sums), sumMap(want)) || len(sums) != 3 {
				t.Errorf("sums made while copying %v differ from the source's %v", sums, want)
			}
			m := sumMap(sums)
			if m["fam/q4/a.gguf"].Size != 4 || len(m["fam/q4/a.gguf"].SHA256) != 64 || m["fam/q4/alias"].Link != "a.gguf" {
				t.Errorf("sums: %+v", sums)
			}
			// the copy checks out against what was made from the source, under its temporary names
			var tmps []string
			for _, r := range rels {
				tmps = append(tmps, r+domain.TierSuffixTmp)
			}
			got, err := mv.Sums(ctx, cold, tmps)
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range got {
				w := m[strings.TrimSuffix(g.Rel, domain.TierSuffixTmp)]
				if !g.Same(w) {
					t.Errorf("%s: %+v vs %+v", g.Rel, g, w)
				}
			}
			// a copy without hashing makes no sums
			if none, err := mv.Copy(ctx, domain.CopyRequest{SrcRoot: fast, DstRoot: cold, Rels: []string{"fam/q8/c.gguf"}}); err != nil || none != nil {
				t.Errorf("copy without hash: %v %v", none, err)
			}
			if n, err := mv.TmpBytes(ctx, cold, []string{"fam/q4/a.gguf", "fam/q4/sub/b.bin", "fam/q8/c.gguf", "not/there"}); err != nil || n != 4+2+6 {
				t.Errorf("tmp bytes %d %v", n, err)
			}
			// one changed byte is seen
			write(t, cold, "fam/q4/a.gguf"+domain.TierSuffixTmp, "aaab")
			if again, _ := mv.Sums(ctx, cold, []string{"fam/q4/a.gguf" + domain.TierSuffixTmp}); again[0].SHA256 == m["fam/q4/a.gguf"].SHA256 {
				t.Error("a changed byte went unseen")
			}
			if _, err := mv.Sums(ctx, fast, []string{"nope"}); err == nil {
				t.Error("a missing file has a sum")
			}

			// rename never replaces
			final := filepath.Join(cold, "fam/q4/b")
			if err := mv.Rename(ctx, filepath.Join(cold, "fam/q4/sub/b.bin"+domain.TierSuffixTmp), final); err != nil {
				t.Fatal(err)
			}
			write(t, cold, "other", "x")
			if err := mv.Rename(ctx, filepath.Join(cold, "other"), final); err == nil {
				t.Error("a rename replaced a file")
			}
			if b, _ := os.ReadFile(final); string(b) != "bb" {
				t.Errorf("the target was replaced: %q", b)
			}

			// remove takes the parents that are left empty, never the root
			if err := mv.Remove(ctx, fast, "fam/q4/a.gguf"); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(fast, "fam", "q8")); err != nil {
				t.Errorf("the sibling is gone: %v", err)
			}
			if err := mv.Remove(ctx, fast, "fam/q8/c.gguf"); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(fast, "fam", "q8")); err == nil {
				t.Error("the empty parent stayed")
			}
			if _, err := os.Stat(fast); err != nil {
				t.Errorf("the root went: %v", err)
			}
		})
	}
}

func TestModelMoverSmallFilesAndMount(t *testing.T) {
	ctx := context.Background()
	for name, mv := range movers(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "fam.sha256.json")
			if _, ok, err := mv.ReadFile(ctx, p); ok || err != nil {
				t.Errorf("absent: %v %v", ok, err)
			}
			if err := mv.WriteFile(ctx, p, []byte("{\"files\": {}}\n")); err != nil {
				t.Fatal(err)
			}
			if b, ok, err := mv.ReadFile(ctx, p); !ok || err != nil || strings.TrimSpace(string(b)) != `{"files": {}}` {
				t.Errorf("read %q %v %v", b, ok, err)
			}
			// a file well over the 128 KiB of a command line goes through (by standard input)
			big := []byte(strings.Repeat("0123456789abcdef", 64<<10)) // 1 MiB
			if err := mv.WriteLarge(ctx, p, big); err != nil {
				t.Fatal(err)
			}
			if b, ok, err := mv.ReadFile(ctx, p); !ok || err != nil || len(b) != len(big) {
				t.Errorf("big read: %d %v %v", len(b), ok, err)
			}
			if left, _ := filepath.Glob(p + "*" + domain.TierSuffixTmp); len(left) != 0 {
				t.Errorf("a temporary file was left: %v", left)
			}
			if _, _, err := mv.ReadFile(ctx, "relative"); err == nil {
				t.Error("relative path")
			}
		})
	}
}

// The no-copy-on-write attribute: a copy that is asked to prepare directories makes them first
// (a file system without the attribute is skipped quietly, the copy goes on), and the machine
// says which directories have it.
func TestModelMoverNoCow(t *testing.T) {
	ctx := context.Background()
	for name, mv := range movers(t) {
		t.Run(name, func(t *testing.T) {
			src, dst := t.TempDir(), t.TempDir()
			write(t, src, "fam/q4/a", "aa")
			if _, err := mv.Copy(ctx, domain.CopyRequest{SrcRoot: src, DstRoot: dst, Rels: []string{"fam/q4/a"}, NoCow: []string{"fam", "fam/q4"}}); err != nil {
				t.Fatal(err)
			}
			if st, err := os.Stat(filepath.Join(dst, "fam/q4")); err != nil || !st.IsDir() {
				t.Fatalf("the directory was not prepared: %v", err)
			}
			if b, _ := os.ReadFile(filepath.Join(dst, "fam/q4/a"+domain.TierSuffixTmp)); string(b) != "aa" {
				t.Errorf("copy %q", b)
			}
			got, err := mv.NoCowDirs(ctx, dst, []string{"fam", "fam/q4", "other"})
			if err != nil {
				t.Fatal(err)
			}
			if name == "fake" && !reflect.DeepEqual(got, []string{"fam", "fam/q4"}) {
				t.Errorf("the fake lost the attribute: %v", got)
			}
			if name == "shell" && len(got) > 2 {
				t.Errorf("shell: %v", got)
			}
			if none, err := mv.NoCowDirs(ctx, src, []string{"fam"}); err != nil || len(none) != 0 {
				t.Errorf("a directory that was never prepared: %v %v", none, err)
			}
		})
	}
}

// Mount runs the command as it stands, once.
func TestModelMoverMount(t *testing.T) {
	ctx := context.Background()
	mv := movers(t)["shell"]
	dir := t.TempDir()
	mark := filepath.Join(dir, "it's here")
	if err := mv.Mount(ctx, []string{"touch", mark}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); err != nil {
		t.Errorf("the command did not run: %v", err)
	}
	// no shell: a word is not interpreted
	if err := mv.Mount(ctx, []string{"touch", filepath.Join(dir, "a;b")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a;b")); err != nil {
		t.Errorf("the word was read by a shell: %v", err)
	}
	if err := mv.Mount(ctx, []string{"false"}); err == nil {
		t.Error("a failing command succeeded")
	}
	if err := mv.Mount(ctx, nil); err == nil {
		t.Error("no command")
	}
}

// Paths that could be read as something else are refused before anything runs.
func TestModelMoverRefusesBadPaths(t *testing.T) {
	ctx := context.Background()
	for name, mv := range movers(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := mv.Files(ctx, "relative"); err == nil {
				t.Error("relative root")
			}
			for _, rel := range []string{"", "../x", "/abs", "a/../b", "a\nb"} {
				if _, err := mv.Copy(ctx, domain.CopyRequest{SrcRoot: dir, DstRoot: dir, Rels: []string{rel}}); err == nil {
					t.Errorf("copy %q", rel)
				}
				if _, err := mv.Sums(ctx, dir, []string{rel}); err == nil {
					t.Errorf("sums %q", rel)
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

func TestParseFiles(t *testing.T) {
	f := fieldSep
	out := "1700000000.5" + f + "10" + f + "f" + f + "fam/a" + f + "\x00" +
		"1700000001.0" + f + "99" + f + "l" + f + "fam/l" + f + "a" + "\x00" +
		"1700000002.0" + f + "5" + f + "f" + f + "bad\nname" + f + "\x00" + // a newline in a name: left out
		"1700000003.0" + f + "5" + f + "f" + f + "../x" + f + "\x00"
	got, err := parseFiles([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if relsOf(got) != "fam/a|fam/l" || got[0].Size != 10 || got[1].Link != "a" || got[1].Size != 0 || got[0].Mtime.Unix() != 1700000000 {
		t.Fatalf("files: %+v", got)
	}
	for _, bad := range []string{"x\x00", "1.0" + f + "n" + f + "f" + f + "p" + f + "\x00", "1.0" + f + "-1" + f + "f" + f + "p" + f + "\x00"} {
		if _, err := parseFiles([]byte(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestParseSums(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got, err := parseSums("a/b\t7\t" + h + "\x00l\tL\tto\ttab\x00")
	if err != nil || len(got) != 2 || got[0].Size != 7 || got[0].SHA256 != h || got[1].Link != "to\ttab" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"a\t1\x00", "a\tx\t" + h + "\x00", "a\t1\tshort\x00"} {
		if _, err := parseSums(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestTierScriptsQuoteEveryPath(t *testing.T) {
	root, rel := "/mnt/it's here", "fam/a b;touch x"
	req := domain.CopyRequest{SrcRoot: root, DstRoot: root + "2", Rels: []string{rel}, NoCow: []string{"fam"}, Hash: true}
	for what, script := range map[string]string{
		"files":  filesScript(root),
		"copy":   copyScript(req),
		"sums":   sumsScript(root, []string{rel}),
		"rename": renameScript(root+"/a", root+"/b"),
		"remove": removeScript(root, rel),
	} {
		if !strings.Contains(script, `'/mnt/it'\''s here`) {
			t.Errorf("%s: the root is not quoted: %s", what, script)
		}
	}
	for what, script := range map[string]string{"copy": copyScript(req), "sums": sumsScript(root, []string{rel}), "remove": removeScript(root, rel)} {
		if !strings.Contains(script, `'fam/a b;touch x'`) {
			t.Errorf("%s: the path is not quoted: %s", what, script)
		}
	}
	// the source is read once: one cat feeds both the copy and the sum, and the attribute is set before any copy
	s := copyScript(req)
	if strings.Count(s, "cat --") != 1 || !strings.Contains(s, "| tee -- \"$tmp\" | sha256sum") || strings.Index(s, "nc 'fam'") > strings.Index(s, "f 'fam/a b;touch x'") {
		t.Errorf("copy script: %s", s)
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
