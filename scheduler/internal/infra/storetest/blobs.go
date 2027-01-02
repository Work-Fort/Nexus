// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudresults"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
)

// pattern is n bytes that differ from one chunk to the next.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// chunks is how many pieces of content the database has.
func chunks(t *testing.T, s Store) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(t.Context(), "SELECT COUNT(*) FROM blob_chunks").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func write(t *testing.T, s Store, b []byte) domain.Blob {
	t.Helper()
	blob, err := s.WriteBlob(t.Context(), bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if blob.Size != int64(len(b)) || blob.SHA256 != digest(b) {
		t.Fatalf("blob %+v of %d bytes", blob, len(b))
	}
	return blob
}

func testBlobs(t *testing.T) {
	s, ctx := open(t), t.Context()
	const mib = 1 << 20
	data := pattern(2*mib + 7)
	b := write(t, s, data)
	for _, r := range [][2]int64{{0, 1}, {0, int64(len(data))}, {mib - 1, 2}, {mib, mib}, {2*mib + 6, 1}, {5, 2 * mib}, {2 * mib, 100}, {int64(len(data)), 1}} {
		end := min(r[0]+r[1], int64(len(data)))
		if got, err := s.ReadBlob(ctx, b.ID, r[0], r[1]); err != nil || !bytes.Equal(got, data[r[0]:end]) {
			t.Errorf("read %v: %d bytes, %v", r, len(got), err)
		}
	}
	if _, err := s.ReadBlob(ctx, "none", 0, 1); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("read of no content: %v", err)
	}
	if got, err := io.ReadAll(results.OpenBlob(ctx, s, b)); err != nil || !bytes.Equal(got, data) {
		t.Errorf("open: %d bytes, %v", len(got), err)
	}
	wrong := b
	wrong.SHA256 = digest(nil)
	if _, err := io.ReadAll(results.OpenBlob(ctx, s, wrong)); err == nil {
		t.Error("content with another digest was read without an error")
	}
	if e := write(t, s, nil); e.ID != "" {
		t.Errorf("empty content has ID %q", e.ID)
	}

	// what fails leaves nothing
	before := chunks(t, s)
	if _, err := s.WriteBlob(ctx, bytes.NewReader(data), int64(len(data))-1); !errors.Is(err, domain.ErrBlobTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
	broken := errors.New("broken")
	if _, err := s.WriteBlob(ctx, io.MultiReader(bytes.NewReader(data), errReader{broken}), 1<<30); !errors.Is(err, broken) {
		t.Errorf("a reader that fails: %v", err)
	}
	if n := chunks(t, s); n != before {
		t.Errorf("%d chunks after failed writes, want %d", n, before)
	}

	// named content stays, the rest goes
	if err := s.PutBlobFile(ctx, domain.BlobResults, "j", domain.BlobFile{Path: "a", Kind: domain.OutputFile, Blob: b, Modified: time.Now()}); err != nil {
		t.Fatal(err)
	}
	write(t, s, data)
	if err := errors.Join(s.DropUnnamedBlobs(ctx), s.DropBlobs(ctx, b.ID, "")); err != nil {
		t.Fatal(err)
	}
	if n := chunks(t, s); n != 3 {
		t.Errorf("%d chunks, want the 3 of the named content", n)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func testBlobFiles(t *testing.T) {
	s, ctx := open(t), t.Context()
	at := time.UnixMilli(1_700_000_000_123).UTC()
	file := func(path, content string) domain.BlobFile {
		return domain.BlobFile{Path: path, Kind: domain.OutputFile, Mode: 0o640, Blob: write(t, s, []byte(content)), Modified: at}
	}
	paths := func(space, owner string) []string {
		t.Helper()
		files, err := s.BlobFiles(ctx, space, owner)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			t.Fatal(err)
		}
		var out []string
		for _, f := range files {
			out = append(out, f.Path)
		}
		return out
	}
	want := func(got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	f := file("d/x", "one")
	must(s.PutBlobFile(ctx, domain.BlobResults, "j", f))
	want(paths(domain.BlobResults, "j"), ".", "d/x")
	if got, _ := s.BlobFiles(ctx, domain.BlobResults, "j"); !reflect.DeepEqual(got[1], f) {
		t.Errorf("stored %+v, want %+v", got[1], f)
	}
	must(s.PutBlobFile(ctx, domain.BlobResults, "j", file("d/x", "two")))
	if n := chunks(t, s); n != 1 {
		t.Errorf("%d chunks after a replacement, want 1", n)
	}

	// adding the same content again changes nothing; other content is refused, with all
	must(s.AddBlobFiles(ctx, domain.BlobResults, "j", []domain.BlobFile{file("d/x", "two"), file("dd", "three")}))
	want(paths(domain.BlobResults, "j"), ".", "d/x", "dd")
	late := file("new", "four")
	if err := s.AddBlobFiles(ctx, domain.BlobResults, "j", []domain.BlobFile{late, file("dd", "other")}); !errors.Is(err, domain.ErrBlobConflict) {
		t.Errorf("other content at the same path: %v", err)
	}
	want(paths(domain.BlobResults, "j"), ".", "d/x", "dd")
	must(s.DropUnnamedBlobs(ctx))

	// content that is not all there is never named
	short := late
	short.Blob.ID, short.Blob.Size = rest(t, s), 99
	if err := s.PutBlobFile(ctx, domain.BlobResults, "j", short); err == nil {
		t.Error("a file with missing content was stored")
	}

	// the spaces and the owners are apart
	must(s.ReplaceBlobFiles(ctx, domain.BlobBundles, "j", []domain.BlobFile{file("b", "bundle")}))
	must(s.ReplaceBlobFiles(ctx, domain.BlobBundles, "a", []domain.BlobFile{file("old", "x"), file("old2", "y")}))
	must(s.ReplaceBlobFiles(ctx, domain.BlobBundles, "a", []domain.BlobFile{file("c", "z")}))
	want(paths(domain.BlobBundles, "a"), "c")
	owners, err := s.BlobOwners(ctx, domain.BlobBundles)
	must(err)
	want(owners, "a", "j")

	// "d" is not "dd"
	for _, found := range []bool{true, false} {
		if got, err := s.RemoveBlobFiles(ctx, domain.BlobResults, "j", "d"); err != nil || got != found {
			t.Errorf("remove d: %v, %v, want %v", got, err, found)
		}
	}
	want(paths(domain.BlobResults, "j"), ".", "dd")
	_, err = s.RemoveBlobFiles(ctx, domain.BlobResults, "j", ".")
	must(err)
	if _, err := s.BlobFiles(ctx, domain.BlobResults, "j"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("files of a removed owner: %v", err)
	}
	want(paths(domain.BlobBundles, "j"), "b")
}

// rest is content that nothing names.
func rest(t *testing.T, s Store) string { return write(t, s, []byte("rest")).ID }

// bundleLimit is the byte budget of the bundles here; a tar has some KiB of its own.
const bundleLimit = 16 << 10

// testBlobBackends runs one suite against every place bundles and results can be in.
func testBlobBackends(t *testing.T) {
	t.Run("bundles", func(t *testing.T) {
		s := open(t)
		for name, st := range map[string]domain.BundleStore{
			"filesystem": bundles.New(filepath.Join(t.TempDir(), "bundles"), bundleLimit),
			"database":   bundles.NewDatabase(s, bundleLimit),
		} {
			t.Run(name, func(t *testing.T) { testBundles(t, st) })
		}
		if n := chunks(t, s); n != 0 {
			t.Errorf("%d chunks are left of deleted bundles", n)
		}
	})
	for name, make := range map[string]func(t *testing.T, s Store) resultsBackend{
		"filesystem": filesBackend, "database": databaseBackend, "object storage": objectsBackend,
	} {
		t.Run("results/"+name, func(t *testing.T) { testResults(t, make(t, open(t))) })
	}
	t.Run("archive", testArchive)
}

func tarOf(t *testing.T, entries ...tar.Header) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range entries {
		content := h.Linkname // of a file here
		if h.Typeflag == tar.TypeReg {
			h.Linkname, h.Size = "", int64(len(content))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = io.WriteString(tw, content)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &b
}

func testBundles(t *testing.T, st domain.BundleStore) {
	check := func(got *domain.BundleInfo, err error, size int64, files ...string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if got.SizeBytes != size || !slices.Equal(got.Files, files) || time.Since(got.UpdatedAt) > time.Hour {
			t.Errorf("bundle %+v, want %d bytes in %q", got, size, files)
		}
	}
	// the digest is over names and contents, so it is the same wherever a bundle is
	sum := func(parts ...string) string {
		var b []byte
		for i := 0; i < len(parts); i += 2 {
			b = append(append(append(b, parts[i]...), 0), parts[i+1]...)
		}
		return digest(b)
	}
	if list, err := st.List(); err != nil || list == nil || len(list) != 0 {
		t.Errorf("list of an empty store: %v, %v", list, err)
	}
	info, err := st.PutFile("tools", "bin/run.sh", 0, strings.NewReader("echo"))
	check(info, err, 4, "bin/run.sh")
	info, err = st.PutFile("tools", "", 0o600, strings.NewReader(""))
	check(info, err, 4, "bin/run.sh", "tools")
	info, err = st.PutFile("tools", "./bin/run.sh", 0, strings.NewReader("echo 2"))
	check(info, err, 6, "bin/run.sh", "tools")
	if want := sum("bin/run.sh", "echo 2", "tools", ""); info.SHA256 != want {
		t.Errorf("digest %s, want %s", info.SHA256, want)
	}

	var packed bytes.Buffer
	if err := st.ExportArchive("tools", &packed); err != nil {
		t.Fatal(err)
	}
	copied, err := st.PutArchive("copy", &packed)
	check(copied, err, 6, "bin/run.sh", "tools")
	if copied.SHA256 != info.SHA256 {
		t.Error("an exported bundle has another digest")
	}
	packed.Reset()
	if err := st.ExportArchive("copy", &packed); err != nil {
		t.Fatal(err)
	}
	if got := modes(t, &packed); !maps.Equal(got, map[string]int64{"bin/run.sh": 0o755, "tools": 0o600}) {
		t.Errorf("modes %v", got)
	}

	// an archive replaces the bundle, or leaves it as it was
	reg := func(name, content string) tar.Header {
		return tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Linkname: content}
	}
	info, err = st.PutArchive("copy", tarOf(t, tar.Header{Typeflag: tar.TypeDir, Name: "./d/", Mode: 0o755}, reg("./d/a", "1"), reg("d/a", "22")))
	check(info, err, 2, "d/a")
	for what, bad := range map[string]*bytes.Buffer{
		"traversal": tarOf(t, reg("ok", "x"), reg("../x", "x")),
		"link":      tarOf(t, reg("ok", "x"), tar.Header{Typeflag: tar.TypeSymlink, Name: "l", Linkname: "/etc/passwd"}),
		"too large": tarOf(t, reg("ok", strings.Repeat("x", bundleLimit)), reg("more", "x")),
		"not a tar": bytes.NewBufferString("\x1f\x8bnothing"),
	} {
		if _, err := st.PutArchive("copy", bad); !errors.Is(err, rootdomain.ErrValidation) {
			t.Errorf("%s: %v, want ErrValidation", what, err)
		}
	}
	if _, err := st.PutArchive("copy", tarOf(t, reg("x", "1"), reg("x/y", "2"))); err == nil {
		t.Error("an archive with a file that is a directory too was taken")
	}
	info, err = st.Get("copy")
	check(info, err, 2, "d/a")

	for _, f := range [][2]string{{"Bad", "a"}, {"..", "a"}, {"tools", "../a"}, {"tools", "/a"}, {"tools", `a\b`}} {
		if _, err := st.PutFile(f[0], f[1], 0, strings.NewReader("x")); !errors.Is(err, rootdomain.ErrValidation) {
			t.Errorf("put %q: %v, want ErrValidation", f, err)
		}
	}
	if _, err := st.PutFile("tools", "big", 0, strings.NewReader(strings.Repeat("x", bundleLimit+1))); !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("a file over the limit: %v", err)
	}
	if _, err := st.PutFile("tools", "bin", 0, strings.NewReader("x")); err == nil {
		t.Error("a file in place of a directory was taken")
	}

	list, err := st.List()
	if err != nil || len(list) != 2 || list[0].Name != "copy" || list[1].Name != "tools" {
		t.Errorf("list %+v, %v", list, err)
	}
	if err := errors.Join(st.Delete("copy"), st.Delete("tools")); err != nil {
		t.Fatal(err)
	}
	_, gerr := st.Get("tools")
	for _, err := range []error{gerr, st.Delete("tools"), st.ExportArchive("tools", io.Discard)} {
		if !errors.Is(err, rootdomain.ErrNotFound) {
			t.Errorf("a deleted bundle: %v, want ErrNotFound", err)
		}
	}
}

func modes(t *testing.T, packed io.Reader) map[string]int64 {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "b")
	st := bundles.New(dir, 0)
	if _, err := st.PutArchive("m", packed); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	_ = filepath.WalkDir(filepath.Join(dir, "m"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			fi, _ := d.Info()
			rel, _ := filepath.Rel(filepath.Join(dir, "m"), p)
			out[rel] = int64(fi.Mode().Perm())
		}
		return err
	})
	return out
}

// resultsReader is everything that reads a job's results.
type resultsReader interface {
	domain.OutputStore
	domain.ArtifactReader
	domain.SpanSource
}

// resultsBackend is a place of results: put stores a job's files, by their paths.
type resultsBackend struct {
	resultsReader
	put func(job string, files map[string]string)
}

// putFiles writes a job's files under root, last changed long ago.
func putFiles(t *testing.T, root, job string, files map[string]string) {
	t.Helper()
	old := time.Now().Add(-48 * time.Hour)
	for name, content := range files {
		p := filepath.Join(root, job, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(content), 0o644), os.Chtimes(p, old, old)); err != nil {
			t.Fatal(err)
		}
	}
}

type filesReader struct {
	results.Outputs
	results.Reader
}

func filesBackend(t *testing.T, _ Store) resultsBackend {
	root := t.TempDir()
	return resultsBackend{filesReader{Outputs: results.Outputs{Root: root}}, func(job string, files map[string]string) { putFiles(t, root, job, files) }}
}

func archiveOf(root string, s Store) *results.Archive {
	return &results.Archive{Files: results.Outputs{Root: root}, Stored: results.Database{Blobs: s}, MaxJob: 1 << 30, Settle: time.Hour,
		Ended: func(context.Context, string) (time.Time, bool) { return time.Now().Add(-24 * time.Hour), true },
		Log:   slog.New(slog.DiscardHandler)}
}

func databaseBackend(t *testing.T, s Store) resultsBackend {
	root := t.TempDir()
	a := archiveOf(root, s)
	return resultsBackend{a.Stored, func(job string, files map[string]string) {
		putFiles(t, root, job, files)
		a.Sweep(t.Context())
		if _, err := os.Lstat(filepath.Join(root, job)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the files of %s were not moved: %v", job, err)
		}
	}}
}

type oneStore struct{ st *cloudfake.Store }

func (o oneStore) Object(_, key string) (rootdomain.StagingStore, string, error) {
	return o.st, key, nil
}

// objectsBackend is what a stateless broker has: only PostgreSQL has its index.
func objectsBackend(t *testing.T, s Store) resultsBackend {
	index, ok := s.(domain.CloudStepStore)
	if !ok {
		t.Skip("this database has no index of objects")
	}
	st := cloudfake.NewStore()
	return resultsBackend{cloudresults.Store{Index: index, Objects: oneStore{st}}, func(job string, files map[string]string) {
		ctx := t.Context()
		if err := s.CreateJob(ctx, &domain.Job{ID: job, Owner: "o"}); err != nil {
			t.Fatal(err)
		}
		var objs []domain.StepObject
		for name, content := range files {
			if step, ok := strings.CutSuffix(name, ".log"); ok {
				if _, err := index.AppendStepLog(ctx, job, step, 0, []byte(content), domain.StepLogState{}); err != nil {
					t.Fatal(err)
				}
				continue
			}
			o := domain.StepObject{Kind: domain.StepObjectOutput, Name: name, ObjectKey: fmt.Sprintf("%s/out/%d", job, len(objs)), Size: int64(len(content)), SHA256: digest([]byte(content))}
			if step, span, ok := strings.Cut(name, "/spans/"); ok {
				o.Kind, o.Step, o.Name = domain.StepObjectSpan, step, strings.TrimSuffix(span, ".json")
			}
			if err := st.Upload(ctx, o.ObjectKey, strings.NewReader(content), o.Size); err != nil {
				t.Fatal(err)
			}
			objs = append(objs, o)
		}
		if err := index.AddStepObjects(ctx, job, objs); err != nil {
			t.Fatal(err)
		}
	}}
}

func testResults(t *testing.T, b resultsBackend) {
	ctx := t.Context()
	zw, _ := zstd.NewWriter(nil)
	big := string(pattern(1<<20 + 100))
	b.put("job1", map[string]string{
		"01-step.log":            "one\ntwo\nthree\n",
		"artifacts/app.bin":      "ab\x00cd",
		"artifacts/big.bin":      big,
		"artifacts/empty":        "",
		"artifacts/sub/note.txt": "hello",
		"artifacts/t.txt.zst":    string(zw.EncodeAll([]byte("l1\nl2\nl3\n"), nil)),
		"01-step/spans/a.json":   `{"v":1}`,
		"01-step/spans/b.json":   `{"v":2}`,
		"01-step/spans/bad.json": `{"v":`,
	})
	b.put("job2", map[string]string{"artifacts/mine": "other"})

	list := func(rel string, limit int) (out []string, truncated bool, err error) {
		es, truncated, err := b.List(ctx, "job1", rel, limit)
		for _, e := range es {
			out = append(out, fmt.Sprintf("%s %s %d", e.Kind, e.Name, e.Size))
		}
		return out, truncated, err
	}
	for rel, want := range map[string][]string{
		"":              {"dir 01-step 0", "file 01-step.log 14", "dir artifacts 0"},
		"artifacts/sub": {"file note.txt 5"},
		"01-step/spans": {"file a.json 7", "file b.json 7", "file bad.json 5"},
	} {
		if got, trunc, err := list(rel, 0); err != nil || trunc || !slices.Equal(got, want) {
			t.Errorf("list %q: %q, %v, %v, want %q", rel, got, trunc, err, want)
		}
	}
	if got, trunc, err := list("artifacts", 2); err != nil || !trunc || len(got) != 2 {
		t.Errorf("a list with a limit: %q, %v, %v", got, trunc, err)
	}

	for _, r := range []struct {
		rel  string
		q    domain.OutputQuery
		want domain.OutputRead
	}{
		{"01-step.log", domain.OutputQuery{MaxBytes: 100}, domain.OutputRead{Data: []byte("one\ntwo\nthree\n"), Size: 14, Next: 14}},
		{"01-step.log", domain.OutputQuery{MaxBytes: 4, Offset: 4}, domain.OutputRead{Data: []byte("two\n"), Size: 14, Offset: 4, Next: 8, Truncated: true}},
		{"01-step.log", domain.OutputQuery{MaxBytes: 100, TailLines: 1}, domain.OutputRead{Data: []byte("three\n"), Size: 14, Offset: 8, Next: 14}},
		{"01-step.log", domain.OutputQuery{MaxBytes: 9, Offset: 99}, domain.OutputRead{Data: []byte{}, Size: 14, Offset: 14, Next: 14}},
		{"artifacts/empty", domain.OutputQuery{MaxBytes: 9}, domain.OutputRead{Data: []byte{}}},
		{"artifacts/app.bin", domain.OutputQuery{MaxBytes: 9, Raw: true}, domain.OutputRead{Data: []byte("ab\x00cd"), Size: 5, Next: 5}},
		{"artifacts/big.bin", domain.OutputQuery{MaxBytes: 20, Raw: true, Offset: 1<<20 - 10}, domain.OutputRead{Data: []byte(big[1<<20-10 : 1<<20+10]), Size: int64(len(big)), Offset: 1<<20 - 10, Next: 1<<20 + 10, Truncated: true}},
	} {
		if got, err := b.Read(ctx, "job1", r.rel, r.q); err != nil || !reflect.DeepEqual(got, r.want) {
			t.Errorf("read %s %+v: %.99q..., %v", r.rel, r.q, got.Data, err)
		}
	}
	_, disk := b.resultsReader.(filesReader)
	if _, err := exec.LookPath("zstd"); err == nil || !disk { // files are unpacked with the program
		got, err := b.Read(ctx, "job1", "artifacts/t.txt.zst", domain.OutputQuery{MaxBytes: 99, TailLines: 2, Decompress: true})
		if err != nil || string(got.Data) != "l2\nl3\n" {
			t.Errorf("unpacked tail: %q, %v", got.Data, err)
		}
	}
	if e, err := b.Stat(ctx, "job1", "artifacts/sub/note.txt"); err != nil || e.Name != "note.txt" || e.Kind != domain.OutputFile || e.Size != 5 || e.Modified.IsZero() {
		t.Errorf("stat of a file: %+v, %v", e, err)
	}
	for _, rel := range []string{"", "artifacts", "artifacts/sub/", "01-step/spans"} {
		if e, err := b.Stat(ctx, "job1", rel); err != nil || e.Kind != domain.OutputDir {
			t.Errorf("stat of %q: %+v, %v", rel, e, err)
		}
	}

	// one answer to what is refused, from every function
	for _, r := range []struct {
		job, rel string
		want     error
	}{
		{"job1", "../job2/artifacts/mine", domain.ErrOutputPath}, {"job1", "/etc/passwd", domain.ErrOutputPath}, {"../job2", "x", domain.ErrOutputPath},
		{"job1", "01-step.log/x", domain.ErrOutputPath},
		{"job1", "artifacts/mine", domain.ErrNotFound}, {"job1", "artifacts/su", domain.ErrNotFound}, {"job3", "x", domain.ErrNotFound},
	} {
		_, serr := b.Stat(ctx, r.job, r.rel)
		_, _, lerr := b.List(ctx, r.job, r.rel, 0)
		_, rerr := b.Read(ctx, r.job, r.rel, domain.OutputQuery{MaxBytes: 1})
		_, _, oerr := b.OpenFile(ctx, r.job, r.rel)
		for what, err := range map[string]error{"stat": serr, "list": lerr, "read": rerr, "open": oerr} {
			if !errors.Is(err, r.want) {
				t.Errorf("%s of %s %q: %v, want %v", what, r.job, r.rel, err, r.want)
			}
		}
	}
	for what, r := range map[string]struct {
		rel  string
		q    domain.OutputQuery
		want error
	}{
		"binary": {"artifacts/app.bin", domain.OutputQuery{MaxBytes: 9}, domain.ErrOutputBinary}, "a directory": {"artifacts", domain.OutputQuery{MaxBytes: 9}, domain.ErrOutputPath},
		"no cap": {"01-step.log", domain.OutputQuery{}, domain.ErrOutputQuery}, "not packed": {"01-step.log", domain.OutputQuery{MaxBytes: 9, Decompress: true}, domain.ErrOutputQuery},
	} {
		if _, err := b.Read(ctx, "job1", r.rel, r.q); !errors.Is(err, r.want) {
			t.Errorf("read of %s: %v, want %v", what, err, r.want)
		}
	}
	if _, _, err := b.List(ctx, "job1", "01-step.log", 0); !errors.Is(err, domain.ErrOutputPath) {
		t.Errorf("list of a file: %v", err)
	}

	rc, n, err := b.OpenFile(ctx, "job1", "artifacts/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err = errors.Join(err, rc.Close()); err != nil || n != int64(len(big)) || string(got) != big {
		t.Errorf("open: %d of %d bytes, %v", len(got), n, err)
	}

	spans := func(step string) map[string]any {
		t.Helper()
		out := map[string]any{}
		if err := b.ReadSpans(ctx, filepath.Join("/results/job1", step), func(name string) bool { return name == "a" },
			func(name string, raw map[string]any) { out[name] = raw["v"] }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !disk { // for files the directory itself is asked for
		if got := spans("01-step"); !maps.Equal(got, map[string]any{"b": 2.0}) {
			t.Errorf("spans %v", got)
		}
		if got := spans("02-other"); len(got) != 0 {
			t.Errorf("spans of a step without any: %v", got)
		}
	} else if err := b.ReadSpans(ctx, filepath.Join(b.resultsReader.(filesReader).Root, "job1", "01-step"), func(name string) bool { return name == "a" },
		func(name string, raw map[string]any) {
			if name != "b" || raw["v"] != 2.0 {
				t.Errorf("span %s %v", name, raw)
			}
		}); err != nil {
		t.Error(err)
	}

	// the retention takes the artifacts and nothing else
	if err := b.RemoveDir(ctx, "job1", "../job2"); !errors.Is(err, domain.ErrOutputPath) {
		t.Errorf("remove outside the job: %v", err)
	}
	for range 2 { // again is no error
		if err := b.RemoveDir(ctx, "job1", domain.ArtifactsDir); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Stat(ctx, "job1", "artifacts/app.bin"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("a removed artifact: %v", err)
	}
	_, lerr := b.Stat(ctx, "job1", "01-step.log")
	_, oerr := b.Stat(ctx, "job2", "artifacts/mine")
	if err := errors.Join(lerr, oerr); err != nil {
		t.Errorf("the retention took more: %v", err)
	}
}

// testArchive covers the move of an ended job's files.
func testArchive(t *testing.T) {
	s, root, ctx := open(t), t.TempDir(), t.Context()
	a := archiveOf(root, s)
	ended := map[string]time.Time{}
	a.Ended = func(_ context.Context, id string) (time.Time, bool) { at, ok := ended[id]; return at, ok }
	long := time.Now().Add(-24 * time.Hour)
	onDisk := func(name string) bool { _, err := os.Lstat(filepath.Join(root, name)); return err == nil }
	read := func(job, rel string) string {
		t.Helper()
		r, err := a.Read(ctx, job, rel, domain.OutputQuery{MaxBytes: 1 << 20})
		if err != nil {
			return err.Error()
		}
		return string(r.Data)
	}

	putFiles(t, root, "run", map[string]string{"s.log": "running"})
	putFiles(t, root, "recent", map[string]string{"s.log": "recent"})
	putFiles(t, root, "busy", map[string]string{"s.log": "old", "late.log": "late"})
	putFiles(t, root, "large", map[string]string{"s.log": strings.Repeat("x", 600), "t.log": strings.Repeat("x", 600)})
	putFiles(t, root, "ok", map[string]string{"s.log": "text", "s/spans/a.json": `{"v":1}`, "s/progress.json": `{"done":1}`})
	outside := filepath.Join(t.TempDir(), "secret")
	if err := errors.Join(os.WriteFile(outside, []byte("secret"), 0o600), os.Symlink(outside, filepath.Join(root, "ok", "link")),
		os.Mkdir(filepath.Join(root, "ok", "none"), 0o755), os.Chtimes(filepath.Join(root, "busy", "late.log"), time.Time{}, time.Now())); err != nil {
		t.Fatal(err)
	}
	a.MaxJob = 1000
	ended["recent"], ended["busy"], ended["large"], ended["ok"] = time.Now(), long, long, long
	before, _, err := a.List(ctx, "ok", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	a.Sweep(ctx)

	for job, kept := range map[string]bool{"run": true, "recent": true, "busy": true, "large": true, "ok": false} {
		if onDisk(job) != kept {
			t.Errorf("files of %s on disk: %v, want %v", job, !kept, kept)
		}
		if _, err := s.BlobFiles(ctx, domain.BlobResults, job); errors.Is(err, domain.ErrNotFound) != kept {
			t.Errorf("files of %s in the database: %v", job, err)
		}
	}
	after, _, err := a.List(ctx, "ok", "", 0)
	if err != nil || len(after) != len(before) {
		t.Fatalf("list %+v, %v, before the move %+v", after, err, before)
	}
	for i := range after {
		if after[i].Name != before[i].Name || after[i].Kind != before[i].Kind || after[i].Size != before[i].Size {
			t.Errorf("entry %+v, before the move %+v", after[i], before[i])
		}
	}
	if _, err := a.Stat(ctx, "ok", "link"); !errors.Is(err, domain.ErrOutputPath) {
		t.Errorf("stat of a moved link: %v", err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "secret" {
		t.Errorf("the target of a link: %q, %v", b, err)
	}
	for job, want := range map[string]string{"run": "running", "recent": "recent", "busy": "old", "ok": "text"} {
		if got := read(job, "s.log"); got != want {
			t.Errorf("log of %s: %q, want %q", job, got, want)
		}
	}
	dir, n := filepath.Join(root, "ok", "s"), 0
	if err := a.ReadSpans(ctx, dir, func(string) bool { return false }, func(string, map[string]any) { n++ }); err != nil || n != 1 {
		t.Errorf("%d spans, %v", n, err)
	}
	if raw, _, ok := a.Stored.ReadProgress(ctx, dir); !ok || string(raw) != `{"done":1}` {
		t.Errorf("progress %q, %v", raw, ok)
	}

	// a stop after the files were stored: they are still there, some deleted already
	putFiles(t, root, "ok", map[string]string{"s.log": "text", "more.log": "more"})
	if es, _, err := a.List(ctx, "ok", "", 0); err != nil || len(es) != len(before)+1 {
		t.Errorf("list of a job in both places: %+v, %v", es, err)
	}
	a.Sweep(ctx)
	if onDisk("ok") || read("ok", "more.log") != "more" || read("ok", "s.log") != "text" {
		t.Error("the rest of a job was not moved")
	}
	// a file that came back with other content replaces nothing and is not lost
	putFiles(t, root, "ok", map[string]string{"s.log": "other"})
	a.Sweep(ctx)
	if !onDisk("ok/s.log") || read("ok", "s.log") != "other" {
		t.Error("a file that differs from the stored one was moved or lost")
	}
	if got, err := a.Stored.Read(ctx, "ok", "s.log", domain.OutputQuery{MaxBytes: 99}); err != nil || string(got.Data) != "text" {
		t.Errorf("the stored file: %q, %v", got.Data, err)
	}
	if err := s.DropUnnamedBlobs(ctx); err != nil {
		t.Fatal(err)
	}
	if got := chunks(t, s); got != 4 { // s.log, more.log, the span and the progress
		t.Errorf("%d chunks, want 4", got)
	}
}
