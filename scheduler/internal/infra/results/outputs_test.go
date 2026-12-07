package results

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// outFixture makes <root>/job1/ with files, and a secret beside it that nothing may reveal.
func outFixture(t *testing.T) (Outputs, string) {
	t.Helper()
	root := t.TempDir()
	job := filepath.Join(root, "job1")
	for _, d := range []string{"01-step", "other"} {
		if err := os.MkdirAll(filepath.Join(job, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, s string) {
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("job1/01-step.log", "one\ntwo\nthree\nfour\n")
	write("job1/01-step/progress.json", `{"done":1}`)
	write("job1/blob.bin", "ab\x00cd")
	write("secret.txt", "SECRET")
	if err := os.MkdirAll(filepath.Join(root, "job2"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("job2/mine.txt", "other job")
	return Outputs{Root: root}, root
}

func read(o Outputs, rel string, q domain.OutputQuery) (domain.OutputRead, error) {
	if q.MaxBytes == 0 {
		q.MaxBytes = 1 << 20
	}
	return o.Read(context.Background(), "job1", rel, q)
}

func TestOutputsReadAndTail(t *testing.T) {
	o, _ := outFixture(t)
	r, err := read(o, "01-step.log", domain.OutputQuery{})
	if err != nil || string(r.Data) != "one\ntwo\nthree\nfour\n" || r.Truncated || r.Next != r.Size {
		t.Fatalf("whole: %+v %v", r, err)
	}
	r, err = read(o, "01-step.log", domain.OutputQuery{TailLines: 2})
	if err != nil || string(r.Data) != "three\nfour\n" || r.Truncated {
		t.Fatalf("tail 2: %q %+v %v", r.Data, r, err)
	}
	r, _ = read(o, "01-step.log", domain.OutputQuery{TailLines: 99})
	if string(r.Data) != "one\ntwo\nthree\nfour\n" || r.Truncated {
		t.Fatalf("tail 99: %q %v", r.Data, r.Truncated)
	}
	r, _ = read(o, "01-step.log", domain.OutputQuery{MaxBytes: 5})
	if string(r.Data) != "one\nt" || !r.Truncated || r.Next != 5 {
		t.Fatalf("cap: %q %+v", r.Data, r)
	}
	r, _ = read(o, "01-step.log", domain.OutputQuery{Offset: 5, MaxBytes: 100})
	if string(r.Data) != "wo\nthree\nfour\n" || r.Truncated {
		t.Fatalf("offset: %q", r.Data)
	}
	r, _ = read(o, "01-step.log", domain.OutputQuery{TailLines: 10, MaxBytes: 9})
	if len(r.Data) > 9 {
		t.Fatalf("tail cap: %q %+v", r.Data, r)
	}
	if !r.Truncated {
		t.Errorf("a tail cut by the byte cap must say so: %+v", r)
	}
	r, err = read(o, "01-step/progress.json", domain.OutputQuery{})
	if err != nil || string(r.Data) != `{"done":1}` {
		t.Fatalf("nested: %q %v", r.Data, err)
	}
}

func TestOutputsBinaryNeedsRaw(t *testing.T) {
	o, _ := outFixture(t)
	if _, err := read(o, "blob.bin", domain.OutputQuery{}); !errors.Is(err, domain.ErrOutputBinary) {
		t.Fatalf("binary: %v", err)
	}
	r, err := read(o, "blob.bin", domain.OutputQuery{Raw: true})
	if err != nil || !bytes.Equal(r.Data, []byte("ab\x00cd")) {
		t.Fatalf("raw: %q %v", r.Data, err)
	}
}

func TestOutputsList(t *testing.T) {
	o, root := outFixture(t)
	if err := os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(root, "job1", "escape")); err != nil {
		t.Fatal(err)
	}
	es, trunc, err := o.List(context.Background(), "job1", "", 100)
	if err != nil || trunc {
		t.Fatal(err, trunc)
	}
	kinds := map[string]string{}
	for _, e := range es {
		kinds[e.Name] = e.Kind
	}
	if kinds["01-step"] != domain.OutputDir || kinds["01-step.log"] != domain.OutputFile || kinds["escape"] != domain.OutputLink {
		t.Fatalf("kinds: %v", kinds)
	}
	es, trunc, _ = o.List(context.Background(), "job1", "", 2)
	if len(es) != 2 || !trunc {
		t.Fatalf("limit: %d %v", len(es), trunc)
	}
	if _, _, err := o.List(context.Background(), "job1", "01-step.log", 10); !errors.Is(err, domain.ErrOutputPath) {
		t.Errorf("listing a file: %v", err)
	}
	if _, _, err := o.List(context.Background(), "job1", "escape", 10); !errors.Is(err, domain.ErrOutputPath) {
		t.Errorf("listing a link: %v", err)
	}
}

func TestOutputsRefusePathsThatEscape(t *testing.T) {
	o, root := outFixture(t)
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	job := filepath.Join(root, "job1")
	must(os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(job, "link-out")))
	must(os.Symlink(root, filepath.Join(job, "dir-out")))
	must(os.Symlink("01-step.log", filepath.Join(job, "link-in")))
	must(os.Symlink("../job2/mine.txt", filepath.Join(job, "link-sibling")))
	must(syscall.Mkfifo(filepath.Join(job, "fifo"), 0o600))
	for _, rel := range []string{
		"../secret.txt", "..", "../job2/mine.txt", "a/../../secret.txt", "01-step/../../secret.txt",
		"/etc/passwd", "/", filepath.Join(root, "secret.txt"),
		"link-out", "dir-out/secret.txt", "link-in", "link-sibling", "dir-out",
		"fifo", "01-step", "nope.txt", "01-step.log\x00x", `..\secret.txt`, strings.Repeat("a/", 600),
	} {
		r, err := read(o, rel, domain.OutputQuery{Raw: true})
		if err == nil || strings.Contains(string(r.Data), "SECRET") || strings.Contains(string(r.Data), "other job") {
			t.Errorf("read %q gave %q, %v", rel, r.Data, err)
		}
		if _, _, err := o.List(context.Background(), "job1", rel, 10); err == nil && rel != "01-step" {
			t.Errorf("list %q was allowed", rel)
		}
	}
	// the job id is a path too
	for _, id := range []string{"..", "job1/..", "../job1", "", "job1/01-step", ".status"} {
		if _, err := o.Read(context.Background(), id, "01-step.log", domain.OutputQuery{MaxBytes: 10}); err == nil {
			t.Errorf("job id %q was allowed", id)
		}
	}
	// the job's own directory as a link to another directory
	must(os.Symlink(filepath.Join(root, "job2"), filepath.Join(root, "job3")))
	if _, err := o.Read(context.Background(), "job3", "mine.txt", domain.OutputQuery{MaxBytes: 10}); !errors.Is(err, domain.ErrOutputPath) {
		t.Errorf("job dir as a link: %v", err)
	}
}

func TestOutputsLinkSwappedAfterTheCheck(t *testing.T) {
	o, root := outFixture(t)
	target := filepath.Join(root, "job1", "swap.txt")
	if err := os.WriteFile(target, []byte("fine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, swap := range map[string]func() error{
		"to a link out": func() error {
			return os.Symlink(filepath.Join(root, "secret.txt"), target)
		},
		"to a fifo": func() error { return syscall.Mkfifo(target, 0o600) },
		"directory to a link": func() error {
			return os.Symlink(root, target)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(target, []byte("fine"), 0o600); err != nil {
				t.Fatal(err)
			}
			afterCheck = func() { _ = os.Remove(target); _ = swap() }
			defer func() { afterCheck = nil }()
			r, err := read(o, "swap.txt", domain.OutputQuery{Raw: true})
			if err == nil || strings.Contains(string(r.Data), "SECRET") {
				t.Fatalf("a swapped path was read: %q %v", r.Data, err)
			}
			_ = os.Remove(target)
		})
	}
}

func TestOutputsDirectorySwappedForALinkAfterTheCheck(t *testing.T) {
	o, root := outFixture(t)
	if err := os.MkdirAll(filepath.Join(root, "outside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "outside", "x.txt"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "job1", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "x.txt"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterCheck = func() {
		_ = os.RemoveAll(sub)
		_ = os.Symlink(filepath.Join(root, "outside"), sub)
	}
	defer func() { afterCheck = nil }()
	r, err := read(o, "sub/x.txt", domain.OutputQuery{Raw: true})
	if err == nil || strings.Contains(string(r.Data), "SECRET") {
		t.Fatalf("a directory swapped for a link was followed: %q %v", r.Data, err)
	}
}

func TestOutputsBadQuery(t *testing.T) {
	o, _ := outFixture(t)
	for _, q := range []domain.OutputQuery{{MaxBytes: 0}, {MaxBytes: 10, Offset: -1}, {MaxBytes: 10, TailLines: -1}, {MaxBytes: 10, Decompress: true}} {
		if _, err := o.Read(context.Background(), "job1", "01-step.log", q); !errors.Is(err, domain.ErrOutputQuery) {
			t.Errorf("%+v: %v", q, err)
		}
	}
}

func TestOutputsDecompress(t *testing.T) {
	if _, err := exec.LookPath("zstd"); err != nil {
		t.Skip("zstd is not installed")
	}
	o, root := outFixture(t)
	var text strings.Builder
	for i := 1; i <= 1000; i++ {
		text.WriteString("line ")
		text.WriteString(strings.Repeat("x", i%7))
		text.WriteString("\n")
	}
	plain := filepath.Join(root, "job1", "j.log")
	if err := os.WriteFile(plain, []byte(text.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("zstd", "-q", "-f", "-o", plain+".zst", plain).CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	r, err := read(o, "j.log.zst", domain.OutputQuery{Decompress: true, MaxBytes: 50})
	if err != nil || len(r.Data) != 50 || !r.Truncated || string(r.Data) != text.String()[:50] {
		t.Fatalf("head: %q %v %v", r.Data, r.Truncated, err)
	}
	r, err = read(o, "j.log.zst", domain.OutputQuery{Decompress: true, TailLines: 3})
	lines := strings.Split(strings.TrimSuffix(text.String(), "\n"), "\n")
	if err != nil || string(r.Data) != strings.Join(lines[997:], "\n")+"\n" {
		t.Fatalf("tail: %q %v", r.Data, err)
	}
	if _, err := read(o, "j.log.zst", domain.OutputQuery{}); !errors.Is(err, domain.ErrOutputBinary) {
		t.Errorf("compressed without decompress should look binary: %v", err)
	}
}

func TestOutputsStat(t *testing.T) {
	o, root := outFixture(t)
	ctx := context.Background()
	if e, err := o.Stat(ctx, "job1", "01-step.log"); err != nil || e.Kind != domain.OutputFile || e.Size != 19 {
		t.Errorf("file: %+v %v", e, err)
	}
	if e, err := o.Stat(ctx, "job1", ""); err != nil || e.Kind != domain.OutputDir {
		t.Errorf("job dir: %+v %v", e, err)
	}
	if e, err := o.Stat(ctx, "job1", "01-step"); err != nil || e.Kind != domain.OutputDir {
		t.Errorf("dir: %+v %v", e, err)
	}
	if err := os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(root, "job1", "l")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"l", "../secret.txt", "/etc"} {
		if _, err := o.Stat(ctx, "job1", rel); !errors.Is(err, domain.ErrOutputPath) {
			t.Errorf("%q: %v", rel, err)
		}
	}
	if _, err := o.Stat(ctx, "job1", "nope"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}
