// SPDX-License-Identifier: Apache-2.0
package stager

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	iofs "io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
)

// fakeStore is an in-memory staging store speaking pre-signed GET, PUT and
// form-policy POST. Keys in expired answer 403 like an expired signature.
type fakeStore struct {
	mu       sync.Mutex
	objects  map[string][]byte
	fields   map[string]map[string]string
	expired  map[string]bool
	failOnce map[string]bool
	// onUpload, when set before the run, is called at the start of each upload.
	onUpload func(key string)
	srv      *httptest.Server
}

func newFakeStore(t *testing.T) *fakeStore {
	t.Helper()
	fs := &fakeStore{objects: map[string][]byte{}, fields: map[string]map[string]string{}, expired: map[string]bool{}, failOnce: map[string]bool{}}
	fs.srv = httptest.NewServer(http.HandlerFunc(fs.serve))
	t.Cleanup(fs.srv.Close)
	return fs
}

func (fs *fakeStore) serve(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/")
	if fs.onUpload != nil && r.Method != http.MethodGet {
		fs.onUpload(key)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.expired[key] {
		http.Error(w, "expired", http.StatusForbidden)
		return
	}
	if fs.failOnce[key] {
		delete(fs.failOnce, key)
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		b, ok := fs.objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		fs.objects[key] = b
	case http.MethodPost:
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(f)
		fs.objects[key] = b
		got := map[string]string{}
		for k, v := range r.MultipartForm.Value {
			got[k] = v[0]
		}
		fs.fields[key] = got
	}
}

func (fs *fakeStore) url(key string) string { return fs.srv.URL + "/" + key }

func (fs *fakeStore) put(key string, b []byte) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.objects[key] = b
}

func (fs *fakeStore) get(key string) ([]byte, bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	b, ok := fs.objects[key]
	return b, ok
}

func (fs *fakeStore) keys() []string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var out []string
	for k := range fs.objects {
		out = append(out, k)
	}
	return out
}

func tarZst(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

const nonce = "0123456789abcdef0123"

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type fixture struct {
	store *fakeStore
	s     *Stager
	out   *bytes.Buffer
	man   *cloudstage.Manifest
}

func newFixture(t *testing.T, steps ...[]string) *fixture {
	t.Helper()
	fs := newFakeStore(t)
	src := tarZst(t, map[string]string{"hello.txt": "hi\n", "sub/data.bin": "abc"})
	fs.put("src.tar.zst", src)
	sum := sha256.Sum256(src)
	m := &cloudstage.Manifest{
		Version: 1, Job: "job1", TaskName: "nexus-job1", Nonce: nonce,
		StartDeadline: now.Add(time.Hour),
		Source:        cloudstage.Source{URL: fs.url("src.tar.zst"), SHA256: hex.EncodeToString(sum[:])},
		Env:           map[string]string{"GREETING": "hello"},
		Artifacts: cloudstage.Artifacts{
			Globs:       []string{"*.out"},
			Upload:      cloudstage.Upload{Method: "POST", URL: fs.url("out.tar.zst"), Fields: map[string]string{"policy": "p"}},
			IndexUpload: cloudstage.Upload{Method: "PUT", URL: fs.url("out.json")},
		},
	}
	for i, argv := range steps {
		m.Steps = append(m.Steps, cloudstage.Step{
			Name: "s" + string(rune('0'+i)), Argv: argv, TimeoutS: 30,
			StatusUpload: cloudstage.Upload{Method: "PUT", URL: fs.url("steps/" + string(rune('0'+i)) + ".json")},
		})
	}
	raw, err := cloudstage.EncodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	fs.put("manifest.json", raw)
	out := &bytes.Buffer{}
	s := &Stager{Root: t.TempDir(), Client: fs.srv.Client(), Now: func() time.Time { return now }, Out: out, killWait: 100 * time.Millisecond}
	return &fixture{store: fs, s: s, out: out, man: m}
}

func (f *fixture) status(t *testing.T, i int) (cloudstage.StepStatus, bool) {
	t.Helper()
	b, ok := f.store.get("steps/" + string(rune('0'+i)) + ".json")
	if !ok {
		return cloudstage.StepStatus{}, false
	}
	var st cloudstage.StepStatus
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st, true
}

func sh(script string) []string { return []string{"/bin/sh", "-c", script} }

func TestInitAndRunHappyPath(t *testing.T) {
	f := newFixture(t,
		sh(`cat hello.txt; echo "$GREETING" > greet.out`),
		sh(`test "$NEXUS_WORKSPACE" = "$PWD" && echo art > "$NEXUS_ARTIFACTS/a.txt"`),
	)
	self := filepath.Join(t.TempDir(), "self")
	_ = os.WriteFile(self, []byte("binary"), 0o755)
	f.s.Self = self
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d: %s", code, f.out)
	}
	if b, err := os.ReadFile(filepath.Join(f.s.Root, "bin", "nexus-stager")); err != nil || string(b) != "binary" {
		t.Fatalf("binary not copied: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(f.s.Root, "work", "sub", "data.bin")); string(b) != "abc" {
		t.Fatalf("source not unpacked")
	}
	if code := f.s.Run(ctx); code != 0 {
		t.Fatalf("run = %d: %s", code, f.out)
	}
	for i := range 2 {
		st, ok := f.status(t, i)
		if !ok || st.ExitCode != 0 || st.Index != i {
			t.Fatalf("step %d status %+v ok=%v", i, st, ok)
		}
	}
	log := f.out.String()
	for _, want := range []string{
		cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0),
		cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 1, 0),
		"hi\n",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("log lacks %q:\n%s", want, log)
		}
	}
	if f.store.fields["out.tar.zst"]["policy"] != "p" {
		t.Fatalf("POST policy fields not sent: %v", f.store.fields["out.tar.zst"])
	}
	archive, _ := f.store.get("out.tar.zst")
	dir := t.TempDir()
	if _, err := cloudstage.UnpackTarZst(bytes.NewReader(archive), dir, cloudstage.UnpackLimits{MaxTotalBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "greet.out")); string(b) != "hello\n" {
		t.Fatalf("glob output missing: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "artifacts", "a.txt")); string(b) != "art\n" {
		t.Fatalf("artifacts dir missing: %q", b)
	}
	var idx cloudstage.OutIndex
	raw, _ := f.store.get("out.json")
	if err := json.Unmarshal(raw, &idx); err != nil || len(idx.Files) != 2 {
		t.Fatalf("index %+v err %v", idx, err)
	}
}

func TestRunStopsAtFirstFailure(t *testing.T) {
	f := newFixture(t, sh("exit 0"), sh("exit 3"), sh("touch ran.out"))
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	if code := f.s.Run(ctx); code != 3 {
		t.Fatalf("run = %d, want 3", code)
	}
	if st, _ := f.status(t, 1); st.ExitCode != 3 {
		t.Fatalf("step 1 = %+v", st)
	}
	if _, ok := f.status(t, 2); ok {
		t.Fatal("step 2 ran after a failure")
	}
	if _, err := os.Stat(filepath.Join(f.s.Root, "work", "ran.out")); err == nil {
		t.Fatal("step 2 ran")
	}
	if _, ok := f.store.get("out.tar.zst"); !ok {
		t.Fatal("outputs not uploaded after failure")
	}
}

func TestStepTimeout(t *testing.T) {
	f := newFixture(t, sh("sleep 30 & wait"), sh("true"))
	f.man.Steps[0].TimeoutS = 1
	raw, _ := cloudstage.EncodeManifest(f.man)
	f.store.put("manifest.json", raw)
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	start := time.Now()
	if code := f.s.Run(ctx); code != exitTimeout {
		t.Fatalf("run = %d, want %d: %s", code, exitTimeout, f.out)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("timeout not enforced on the process group")
	}
	if st, _ := f.status(t, 0); !st.TimedOut || st.ExitCode != exitTimeout {
		t.Fatalf("status %+v", st)
	}
	if _, ok := f.status(t, 1); ok {
		t.Fatal("step after timeout ran")
	}
}

func TestStartDeadlinePassed(t *testing.T) {
	f := newFixture(t, sh("touch ran.out"))
	f.s.Now = func() time.Time { return now.Add(2 * time.Hour) }
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d", code)
	}
	if _, err := os.Stat(filepath.Join(f.s.Root, "work", "hello.txt")); err == nil {
		t.Fatal("source unpacked after deadline")
	}
	if code := f.s.Run(ctx); code != 0 {
		t.Fatalf("run = %d", code)
	}
	for _, k := range f.store.keys() {
		if k != "manifest.json" && k != "src.tar.zst" {
			t.Fatalf("uploaded %s after deadline", k)
		}
	}
	if strings.Contains(f.out.String(), "::nexus-step::") {
		t.Fatal("a step marker was printed after deadline")
	}
}

func TestExpiredManifestURL(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.store.expired["manifest.json"] = true
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code == 0 {
		t.Fatal("init succeeded with an expired manifest URL")
	}
}

func TestExpiredStatusURLFailsRun(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.store.expired["steps/0.json"] = true
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	if code := f.s.Run(ctx); code != exitStagerError {
		t.Fatalf("run = %d, want %d", code, exitStagerError)
	}
}

func TestUploadRetriesServerError(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.store.failOnce["steps/0.json"] = true
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	if code := f.s.Run(ctx); code != 0 {
		t.Fatalf("run = %d: %s", code, f.out)
	}
	if _, ok := f.status(t, 0); !ok {
		t.Fatal("status not uploaded after retry")
	}
}

func TestSourceHashMismatch(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.store.put("src.tar.zst", tarZst(t, map[string]string{"evil": "x"}))
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code == 0 {
		t.Fatal("init accepted a source with the wrong hash")
	}
	if _, err := os.Stat(filepath.Join(f.s.Root, "work", "evil")); err == nil {
		t.Fatal("unverified source unpacked")
	}
}

func TestArtifactCaps(t *testing.T) {
	f := newFixture(t, sh("head -c 100 /dev/zero > big.out; echo x > small.out"))
	f.man.Artifacts.MaxFileBytes = 10
	raw, _ := cloudstage.EncodeManifest(f.man)
	f.store.put("manifest.json", raw)
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	if code := f.s.Run(ctx); code != 0 {
		t.Fatalf("run = %d", code)
	}
	var idx cloudstage.OutIndex
	b, _ := f.store.get("out.json")
	_ = json.Unmarshal(b, &idx)
	if len(idx.Files) != 1 || idx.Files[0].Name != "workspace/small.out" || len(idx.Skipped) != 1 {
		t.Fatalf("index %+v", idx)
	}
}

func TestKilledStepGetsOOMHint(t *testing.T) {
	f := newFixture(t, sh("kill -9 $$"))
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	if code := f.s.Run(ctx); code != 137 {
		t.Fatalf("run = %d, want 137", code)
	}
	if st, _ := f.status(t, 0); !st.OOMHint || st.TimedOut {
		t.Fatalf("status %+v", st)
	}
}

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// Without a known owner the init container opens the task's volume to any
// user: an image running as a named non-root USER can read the manifest and
// write the workspace, the artifacts and the outputs archive.
func TestInitWithoutOwnerOpensVolumeToAnyUser(t *testing.T) {
	f := newFixture(t, sh("true"))
	self := filepath.Join(t.TempDir(), "self")
	_ = os.WriteFile(self, []byte("binary"), 0o755)
	f.s.Self = self
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d: %s", code, f.out)
	}
	tarFile := filepath.Join(f.s.Root, "work", "hello.txt")
	if err := os.Chmod(tarFile, 0o644); err != nil { // a non-executable source file
		t.Fatal(err)
	}
	// Re-run the handover over the changed tree to see how a 0644 file comes out.
	if err := f.s.handOver(nil); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]os.FileMode{
		".":                     0o777,
		"manifest.json":         0o644,
		"bin":                   0o755,
		"bin/nexus-stager":      0o755,
		"work":                  0o777,
		"work/sub":              0o777,
		"work/hello.txt":        0o666,
		"work/sub/data.bin":     0o777, // executable in the archive
		cloudstage.ArtifactsDir: 0o777,
	} {
		if got := modeOf(t, filepath.Join(f.s.Root, rel)); got != want {
			t.Errorf("%s mode = %o, want %o", rel, got, want)
		}
	}
}

// With a numeric owner every entry of the volume is chowned to it and keeps
// its tight mode.
func TestInitWithOwnerChownsVolume(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.s.Owner = "1001:1002"
	got := map[string][2]int{}
	f.s.chown = func(p string, uid, gid int) error {
		rel, _ := filepath.Rel(f.s.Root, p)
		got[rel] = [2]int{uid, gid}
		return nil
	}
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d: %s", code, f.out)
	}
	for _, rel := range []string{".", "manifest.json", "bin", "work", "work/hello.txt", "work/sub", "work/sub/data.bin", "artifacts"} {
		if got[rel] != [2]int{1001, 1002} {
			t.Errorf("%s chowned to %v, want 1001:1002", rel, got[rel])
		}
	}
	if len(got) != 8 {
		t.Errorf("chowned %d entries, want 8: %v", len(got), got)
	}
	for rel, want := range map[string]os.FileMode{"manifest.json": 0o600, "work": 0o755, "artifacts": 0o755} {
		if m := modeOf(t, filepath.Join(f.s.Root, rel)); m != want {
			t.Errorf("%s mode = %o, want %o", rel, m, want)
		}
	}
}

// The real chown, to the user running the test, leaves the tree owned by it.
func TestInitWithOwnerRealChown(t *testing.T) {
	f := newFixture(t, sh("echo x > made.out"))
	f.s.Owner = fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d: %s", code, f.out)
	}
	err := filepath.WalkDir(f.s.Root, func(p string, _ iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid() {
			t.Errorf("%s owned by %d:%d", p, st.Uid, st.Gid)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if code := f.s.Run(ctx); code != 0 {
		t.Fatalf("run = %d: %s", code, f.out)
	}
}

// The main container still reads the manifest when the deadline has passed,
// so the handover happens then too.
func TestInitPastDeadlineStillHandsOver(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.s.Now = func() time.Time { return now.Add(2 * time.Hour) }
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d", code)
	}
	if m := modeOf(t, filepath.Join(f.s.Root, "manifest.json")); m != 0o644 {
		t.Fatalf("manifest mode = %o", m)
	}
}

func TestInitRefusesNamedOwner(t *testing.T) {
	f := newFixture(t, sh("true"))
	f.s.Owner = "builder"
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != exitStagerError {
		t.Fatalf("init = %d, want %d", code, exitStagerError)
	}
	if !strings.Contains(f.out.String(), cloudstage.OwnerEnv) {
		t.Fatalf("log does not name %s: %s", cloudstage.OwnerEnv, f.out)
	}
}
