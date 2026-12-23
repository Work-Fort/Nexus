package steprun

// The cloud round trip in one process: the daemon stages a job, the real stager
// (internal/cloudstage/stager) runs its init and main containers against signed URLs
// served over HTTP, and the daemon reads the step statuses, splits the log and
// collects the outputs the way the build's collect step does. Every piece of the wire
// contract between the two sides is exercised here, not mocked.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	"github.com/Work-Fort/Nexus/internal/cloudstage/stager"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
)

// httpStore is a StagingStore whose signed URLs point at an httptest server that
// stores objects: GET reads, form-policy POST (the S3 shape, with SizeEnforced set)
// and PUT write.
type httpStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	srv     *httptest.Server
	put     bool // sign PUT uploads instead of POST
}

var _ rootdomain.StagingStore = (*httpStore)(nil)

func newHTTPStore(t *testing.T) *httpStore {
	t.Helper()
	s := &httpStore{objects: map[string][]byte{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *httpStore) serve(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/")
	var data []byte
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		b, ok := s.objects[key]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
		return
	case http.MethodPut:
		data, _ = io.ReadAll(r.Body)
	case http.MethodPost:
		// Like S3's POST upload: a body without a length is refused.
		if len(r.TransferEncoding) > 0 || r.ContentLength < 0 {
			http.Error(w, "<Error><Code>MissingContentLength</Code></Error>", http.StatusLengthRequired)
			return
		}
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.FormValue("key") != key {
			http.Error(w, "policy key mismatch", http.StatusForbidden)
			return
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		data, _ = io.ReadAll(f)
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	s.objects[key] = data
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *httpStore) Kind() string { return "http-test" }

func (s *httpStore) Upload(_ context.Context, key string, r io.Reader, _ int64) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.objects[key] = b
	s.mu.Unlock()
	return nil
}

func (s *httpStore) Download(_ context.Context, key string, w io.Writer, maxBytes int64) (int64, error) {
	s.mu.Lock()
	b, ok := s.objects[key]
	s.mu.Unlock()
	if !ok {
		return 0, fmt.Errorf("%q: %w", key, rootdomain.ErrStagingNotFound)
	}
	if int64(len(b)) > maxBytes {
		return 0, rootdomain.ErrStagingTooLarge
	}
	n, err := w.Write(b)
	return int64(n), err
}

func (s *httpStore) Stat(_ context.Context, key string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.objects[key]
	return int64(len(b)), ok, nil
}

func (s *httpStore) DeletePrefix(_ context.Context, prefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) {
			delete(s.objects, k)
		}
	}
	return nil
}

func (s *httpStore) SignGet(_ context.Context, key string, _ time.Duration) (string, error) {
	return s.srv.URL + "/" + key, nil
}

func (s *httpStore) SignUpload(_ context.Context, key string, _ time.Duration, maxBytes int64) (rootdomain.SignedUpload, error) {
	if s.put {
		return rootdomain.SignedUpload{Method: rootdomain.SignedUploadPUT, URL: s.srv.URL + "/" + key}, nil
	}
	return rootdomain.SignedUpload{
		Method:       rootdomain.SignedUploadPOST,
		URL:          s.srv.URL + "/" + key,
		Fields:       map[string]string{"key": key, "content-length-range": "1," + strconv.FormatInt(maxBytes, 10)},
		SizeEnforced: true,
	}, nil
}

// roundTrip is one cloud job run end to end.
type roundTrip struct {
	t      *testing.T
	store  *httpStore
	rt     *cloudfake.Runtime
	r      *RemoteRunner
	dir    string
	task   string
	plan   *domain.RemotePlan
	globs  []string
	dest   string // the job's artifacts directory
	stages string // the stager's shared volume (/nexus in a task)
	// afterInit, when set, runs between the init and main containers.
	afterInit func(spec rootdomain.WorkloadSpec)
}

func newRoundTrip(t *testing.T, put bool, secondStep string) *roundTrip {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "input.txt"), []byte("from the source\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newHTTPStore(t)
	store.put = put
	clk := newFakeClock()
	rt := cloudfake.NewRuntime(testPool, cloudfake.WithClock(clk.Now))
	r := &RemoteRunner{
		Pool: testPool, Runtime: rt, Store: store, Prefix: "nexus", ClusterID: "cluster1", StagerImage: "stager:test",
		Poll: time.Millisecond, AdoptWait: time.Minute, Now: clk.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			clk.Advance(d)
			time.Sleep(100 * time.Microsecond)
			return ctx.Err()
		},
	}
	// The profile as cloudBuildCommand expands it: {{artifacts}} is the task's
	// artifacts directory, the globs stay as written.
	vals := domain.BuildValues(&domain.BuildSpec{}, "/nexus/work", "abc123", "/nexus/artifacts")
	sh := func(script string) []string { return []string{"sh", "-c", domain.ExpandBuild(script, vals)} }
	plan := &domain.RemotePlan{
		TaskName: CloudTaskName("cluster1", "job-rt"),
		Steps: []domain.RemoteStep{
			{Name: "build", Argv: sh(`cat input.txt; echo hello > hello.txt; echo report > "$NEXUS_ARTIFACTS/report.txt"; echo built`), Timeout: time.Minute},
			{Name: "test", Argv: sh(secondStep), Timeout: time.Minute},
		},
		Env:           map[string]string{"GREETING": "hi"},
		ArtifactGlobs: []string{"hello.txt"},
		MaxFileBytes:  1 << 20,
		MaxTotalBytes: 4 << 20,
		Timeout:       time.Hour,
		SourceDir:     src,
		StageDir:      filepath.Join(dir, "stage"),
	}
	return &roundTrip{
		t: t, store: store, rt: rt, r: r, dir: dir, task: plan.TaskName, plan: plan,
		globs:  []string{"hello.txt"},
		dest:   filepath.Join(dir, "results", domain.ArtifactsDir),
		stages: filepath.Join(dir, "volume"),
	}
}

func (rtp *roundTrip) command(step int) domain.StepCommand {
	return domain.StepCommand{
		Image:      "builder:1",
		Runtime:    string(rootdomain.CloudRuntimeKind(testPool)),
		JobID:      "job-rt",
		StepIndex:  step,
		LogPath:    filepath.Join(rtp.dir, "results", fmt.Sprintf("step%d.log", step)),
		StatusPath: filepath.Join(rtp.dir, "results", fmt.Sprintf("step%d.status.json", step)),
		Remote:     rtp.plan,
	}
}

// runStager plays the cloud task from the submitted spec: the init container with the
// stager image's argv, then the main container's command, with /nexus mapped to a temp
// directory. The main container's output becomes the task's log; its exit code ends
// the task.
func (rtp *roundTrip) runStager(spec rootdomain.WorkloadSpec) int {
	t := rtp.t
	t.Helper()
	ctx := context.Background()
	if spec.Init == nil || !slices.Equal(spec.Init.Command, []string{"init"}) || spec.Init.SharedPath != cloudstage.DefaultRoot {
		t.Fatalf("init container = %+v", spec.Init)
	}
	if want := []string{cloudstage.DefaultRoot + "/" + cloudstage.BinDir + "/" + cloudstage.StagerBinName, "run"}; !slices.Equal(spec.Command, want) {
		t.Fatalf("main command = %q, want %q", spec.Command, want)
	}
	manifestURL := envValue(spec.Init.Env, cloudstage.ManifestEnv)
	if manifestURL == "" || envValue(spec.Env, cloudstage.ManifestEnv) != manifestURL {
		t.Fatalf("manifest URL: init env %q, main env %q", spec.Init.Env, spec.Env)
	}
	self := filepath.Join(rtp.dir, "stager-binary")
	if err := os.WriteFile(self, []byte("#!/bin/false\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var initLog bytes.Buffer
	// Like cmd/nexus-stager, init takes the main container's user from its environment.
	s := &stager.Stager{Root: rtp.stages, Client: rtp.store.srv.Client(), Now: time.Now, Out: &initLog, Self: self,
		Owner: envValue(spec.Init.Env, cloudstage.OwnerEnv)}
	if code := s.Init(ctx, manifestURL); code != 0 {
		t.Fatalf("stager init exited %d:\n%s", code, initLog.String())
	}
	if rtp.afterInit != nil {
		rtp.afterInit(spec)
	}
	// The main container runs the binary init copied into the shared volume.
	bin := filepath.Join(rtp.stages, strings.TrimPrefix(spec.Command[0], cloudstage.DefaultRoot+"/"))
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("the main container's command is not in the shared volume: %v", err)
	}
	if err := rtp.rt.Start(rtp.task); err != nil {
		t.Fatal(err)
	}
	var mainLog bytes.Buffer
	s.Out = &mainLog
	code := s.Run(ctx)
	var lines []string
	sc := bufio.NewScanner(&mainLog)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := rtp.rt.AppendLog(rtp.task, lines...); err != nil {
		t.Fatal(err)
	}
	if err := rtp.rt.Finish(rtp.task, rootdomain.ExitRecord{ExitCode: code}); err != nil {
		t.Fatal(err)
	}
	return code
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

// collect is the build's collect step for a cloud job (service collectArtifacts):
// download and unpack the outputs, place them, match the profile's globs.
func (rtp *roundTrip) collect() ([]domain.Artifact, error) {
	out := filepath.Join(rtp.dir, "stage", "out")
	if err := rtp.r.CollectOutputs(context.Background(), rtp.task, out); err != nil {
		return nil, err
	}
	ws, err := cloudstage.PlaceOutputs(out, rtp.dest)
	if err != nil {
		return nil, err
	}
	vals := domain.BuildValues(&domain.BuildSpec{}, ws, "abc123", rtp.dest)
	var globs []string
	for _, g := range rtp.globs {
		globs = append(globs, domain.ExpandBuild(g, vals))
	}
	root := &workspace.Root{Dir: rtp.dir}
	return root.Collect(domain.ArtifactRequest{Workspace: ws, Globs: globs, Dest: rtp.dest, MaxFile: 1 << 20, MaxTotal: 4 << 20})
}

// run starts step 0 (staging and submitting the task), plays the task, then watches
// both steps the way the service does: step 1 starts once step 0 has ended.
func (rtp *roundTrip) run() (stagerExit int, procs [2]domain.StepProcess) {
	t := rtp.t
	t.Helper()
	ctx := context.Background()
	p0, err := rtp.r.Start(ctx, rtp.command(0))
	if err != nil {
		t.Fatalf("start step 0: %v", err)
	}
	subs := rtp.rt.Submissions()
	if len(subs) != 1 {
		t.Fatalf("submissions = %d", len(subs))
	}
	stagerExit = rtp.runStager(subs[0])
	waitDone(t, p0)
	procs[0] = p0
	if p0.ExitCode() != 0 {
		return stagerExit, procs
	}
	p1, err := rtp.r.Start(ctx, rtp.command(1))
	if err != nil {
		t.Fatalf("start step 1: %v", err)
	}
	waitDone(t, p1)
	procs[1] = p1
	return stagerExit, procs
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCloudRoundTripPasses(t *testing.T) {
	for _, put := range []bool{false, true} {
		t.Run(map[bool]string{false: "post", true: "put"}[put], func(t *testing.T) {
			rtp := newRoundTrip(t, put, `test -f hello.txt && echo "tested $GREETING"`)
			code, procs := rtp.run()
			if code != 0 {
				t.Fatalf("stager exited %d", code)
			}
			for i, p := range procs {
				if p == nil || p.ExitCode() != 0 {
					t.Fatalf("step %d = %v", i, p)
				}
			}
			// Each step's log holds its own output only, without markers or the
			// stager's own lines.
			if got := readFile(t, rtp.command(0).LogPath); got != "from the source\nbuilt\n" {
				t.Errorf("step 0 log = %q", got)
			}
			if got := readFile(t, rtp.command(1).LogPath); got != "tested hi\n" {
				t.Errorf("step 1 log = %q", got)
			}
			arts, err := rtp.collect()
			if err != nil {
				t.Fatalf("collect: %v", err)
			}
			if len(arts) != 1 || arts[0].Name != "hello.txt" {
				t.Fatalf("artifacts = %+v", arts)
			}
			if got := readFile(t, filepath.Join(rtp.dest, "hello.txt")); got != "hello\n" {
				t.Errorf("hello.txt = %q", got)
			}
			// What the step wrote to {{artifacts}} lands in the job's artifacts directory.
			if got := readFile(t, filepath.Join(rtp.dest, "report.txt")); got != "report\n" {
				t.Errorf("report.txt = %q", got)
			}
		})
	}
}

func TestCloudRoundTripSecondStepFails(t *testing.T) {
	rtp := newRoundTrip(t, false, `echo "failing now"; exit 3`)
	code, procs := rtp.run()
	if code != 3 {
		t.Fatalf("stager exited %d, want 3", code)
	}
	if procs[0].ExitCode() != 0 {
		t.Fatalf("step 0 exit = %d", procs[0].ExitCode())
	}
	p1 := procs[1].(*remoteProc)
	if p1.ExitCode() != 3 || p1.OOMKilled() || p1.Reason() != "" {
		t.Fatalf("step 1: exit %d oom %v reason %q", p1.ExitCode(), p1.OOMKilled(), p1.Reason())
	}
	if !strings.Contains(p1.Detail(), "exit status 3") {
		t.Errorf("step 1 detail = %q", p1.Detail())
	}
	if st, ok := readStatus(rtp.command(1).StatusPath); !ok || st.Exit != 3 {
		t.Errorf("step 1 status file = %+v", st)
	}
	if got := readFile(t, rtp.command(1).LogPath); got != "failing now\n" {
		t.Errorf("step 1 log = %q", got)
	}
}

// usableByOthers fails unless a user who neither owns the volume nor shares its
// group could do what the main container does: read the manifest, run the
// stager binary, change the unpacked source, write the workspace and the
// artifacts directory, and create the outputs archive in the volume's root.
func usableByOthers(t *testing.T, root string) {
	t.Helper()
	need := func(rel string, bits os.FileMode) {
		t.Helper()
		fi, err := os.Stat(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&bits != bits {
			t.Errorf("%s mode %o lacks %o for other users", rel, fi.Mode().Perm(), bits)
		}
	}
	need(".", 0o007)
	need(cloudstage.ManifestFile, 0o004)
	need(cloudstage.BinDir, 0o005)
	need(cloudstage.BinDir+"/"+cloudstage.StagerBinName, 0o005)
	need(cloudstage.ArtifactsDir, 0o007)
	err := filepath.WalkDir(filepath.Join(root, cloudstage.WorkDir), func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if e.IsDir() {
			need(rel, 0o007)
		} else {
			need(rel, 0o006)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A profile image whose USER is a non-root name (Nexus cannot know its uid, so
// the init container gets no owner) still reads the manifest, changes its
// source, writes the workspace and uploads its outputs.
func TestCloudRoundTripNonRootImageUser(t *testing.T) {
	rtp := newRoundTrip(t, false, `echo changed >> input.txt && mkdir -p out/deep && echo deep > out/deep/x && echo "tested $GREETING"`)
	rtp.afterInit = func(spec rootdomain.WorkloadSpec) {
		if v := envValue(spec.Init.Env, cloudstage.OwnerEnv); v != "" {
			t.Fatalf("init got owner %q for an image whose user Nexus does not know", v)
		}
		usableByOthers(t, rtp.stages)
	}
	code, procs := rtp.run()
	if code != 0 {
		t.Fatalf("stager exited %d", code)
	}
	for i, p := range procs {
		if p == nil || p.ExitCode() != 0 {
			t.Fatalf("step %d = %v", i, p)
		}
	}
	arts, err := rtp.collect()
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(arts) != 1 || arts[0].Name != "hello.txt" {
		t.Fatalf("artifacts = %+v", arts)
	}
	if got := readFile(t, filepath.Join(rtp.dest, "report.txt")); got != "report\n" {
		t.Errorf("report.txt = %q", got)
	}
}
