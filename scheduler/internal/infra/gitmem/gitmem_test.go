// SPDX-License-Identifier: Apache-2.0
package gitmem

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// server serves a repository of two commits over https: the first is tagged v1, the second,
// with a large file that does not compress, is main.
func server(t *testing.T) (url string, ca []byte, first, second string) {
	t.Helper()
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	write := func(name string, data []byte, mode os.FileMode) {
		p := filepath.Join(work, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, data, mode)); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", []byte("one"), 0o600)
	write("bin/run", []byte("#!/bin/sh\n"), 0o700)
	if err := os.Symlink("a.txt", filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "init", "-q", "-b", "main")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-q", "-m", "one")
	runGit(t, work, "tag", "-a", "v1", "-m", "v1")
	first = runGit(t, work, "rev-parse", "HEAD")
	write("a.txt", []byte("two"), 0o600)
	big := make([]byte, 200<<10)
	_, _ = rand.Read(big)
	write("big", big, 0o600)
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-q", "-m", "two")
	second = runGit(t, work, "rev-parse", "HEAD")
	runGit(t, dir, "clone", "-q", "--bare", work, "demo.git")
	runGit(t, filepath.Join(dir, "demo.git"), "config", "uploadpack.allowReachableSHA1InWant", "true")
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(&cgi.Handler{Path: bin, Args: []string{"http-backend"}, Dir: dir, Stderr: io.Discard,
		Env: []string{"GIT_PROJECT_ROOT=" + dir, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"}})
	t.Cleanup(srv.Close)
	return srv.URL + "/demo.git", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), first, second
}

// A branch, a tag and a commit are packed as the files of their commit, with no temporary file.
func TestArchive(t *testing.T) {
	url, ca, first, second := server(t)
	locked := filepath.Join(t.TempDir(), "tmp")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", locked)
	for _, c := range []struct{ ref, commit, text string }{{"main", second, "two"}, {"refs/heads/main", second, "two"}, {"v1", first, "one"}, {first, first, "one"}} {
		var out, log bytes.Buffer
		commit, err := Git{CABundle: ca}.Archive(t.Context(), domain.FetchRequest{URL: url, Ref: c.ref}, &out, &log)
		if err != nil || commit != c.commit {
			t.Fatalf("%s = %s, %v; want %s", c.ref, commit, err, c.commit)
		}
		zr, err := zstd.NewReader(&out)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		modes := map[string]int64{}
		for tr := tar.NewReader(zr); ; {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(tr)
			files[h.Name], modes[h.Name] = string(b), h.Mode
		}
		if files["a.txt"] != c.text || files["bin/run"] == "" || modes["bin/run"] != 0o755 || modes["a.txt"] != 0o644 {
			t.Errorf("%s: files %v, modes %v", c.ref, files["a.txt"], modes)
		}
		if _, ok := files["link"]; ok {
			t.Errorf("%s: the symbolic link was packed", c.ref)
		}
		if !strings.Contains(log.String(), c.commit) {
			t.Errorf("%s: log %q", c.ref, log.String())
		}
	}
}

func TestArchiveRefuses(t *testing.T) {
	url, ca, _, _ := server(t)
	for name, c := range map[string]struct {
		url, ref string
		max      int64
		want     error
	}{
		"too large":      {url, "main", 100 << 10, ErrTooLarge},
		"no such ref":    {url, "nope", 0, domain.ErrNoSource},
		"no ref":         {url, "", 0, domain.ErrNoSource},
		"local path":     {"/srv/demo.git", "main", 0, domain.ErrNoSource},
		"file url":       {"file:///srv/demo.git", "main", 0, domain.ErrNoSource},
		"other protocol": {"git://example.com/demo.git", "main", 0, domain.ErrNoSource},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Git{CABundle: ca, MaxBytes: c.max}.Archive(t.Context(), domain.FetchRequest{URL: c.url, Ref: c.ref}, io.Discard, io.Discard)
			if !errors.Is(err, c.want) {
				t.Errorf("error = %v, want %v", err, c.want)
			}
		})
	}
}

// Every way of writing to the buffer of a pack keeps to the limit.
func TestPackBufferLimit(t *testing.T) {
	p := &packBuffer{s: &store{max: 10}}
	if _, err := io.Copy(p, io.LimitReader(rand.Reader, 11)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("copy past the limit: %v, want ErrTooLarge", err)
	}
}
