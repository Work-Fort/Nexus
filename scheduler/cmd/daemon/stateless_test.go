// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudresults"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/postgres"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// Two brokers contend for the database. The first loses the lock while the provider has its
// submission and it has no answer yet; the second adopts that task and ends the job. There is
// one submission, and the first broker stops with the reason.
func TestBrokerLeadershipLoss(t *testing.T) {
	e := newCloudEnv(t)
	first := e.start("")
	first.ready()
	second := e.start("")

	submitted, answer := make(chan struct{}), make(chan struct{})
	e.rt.onSubmit(func(context.Context) error {
		close(submitted)
		<-answer
		return nil // the provider's late answer: the task was accepted
	})
	first.submit("lead-1", "")
	select {
	case <-submitted:
	case <-time.After(60 * time.Second):
		t.Fatal("nothing was submitted")
	}
	if n := e.count(`SELECT count(*) FROM %s.cloud_dispatch_intents WHERE state = 'intended'`); n != 1 {
		t.Errorf("%d intents are stored while the provider is asked, want 1", n)
	}
	if code, _, _ := second.call("GET", "/v1/health", "", ""); code == http.StatusOK {
		t.Error("the broker that waits for the leadership is ready")
	}
	e.dropLeader()
	e.waitFor("the first broker is not ready any more", func() bool {
		code, _, _ := first.call("GET", "/v1/health", "", "")
		return code != http.StatusOK
	})
	close(answer) // the stale broker gets its answer after the loss
	if err := first.ended(); !errors.Is(err, domain.ErrLeadershipLost) {
		t.Errorf("the first broker ended with %v, want ErrLeadershipLost", err)
	}
	second.ready()
	e.worker(1)
	e.openGate("build", "one\n")
	e.openGate("test", "two\n")
	second.waitDone("lead-1")
	if n := len(e.rt.Submissions()); n != 1 {
		t.Errorf("%d submissions, want 1", n)
	}
	if got, want := second.stepLog("lead-1", "build"), "build starts\none\nbuild ends\n"; got != want {
		t.Errorf("build log = %q, want %q", got, want)
	}
	if n := e.count(`SELECT count(*) FROM %s.cloud_dispatch_intents WHERE state <> 'ended'`); n != 0 {
		t.Errorf("%d dispatches are still open", n)
	}
}

// No answer to a submission that the provider took: the task is found, not asked for again.
func TestBrokerUncertainAnswer(t *testing.T) {
	e := newCloudEnv(t)
	b := e.start("")
	b.ready()
	e.rt.onSubmit(func(context.Context) error { return errNoAnswer })
	b.submit("ack-1", "")
	e.worker(1)
	e.openGate("build", "")
	e.openGate("test", "")
	b.waitDone("ack-1")
	if n := len(e.rt.Submissions()); n != 1 {
		t.Errorf("%d submissions, want 1", n)
	}
}

// A watcher that goes on after its daemon lost the leadership stores nothing: no log, no
// result, no confirmation, and it stops no task.
func TestBrokerLeadershipLossStaleWriter(t *testing.T) {
	m := newStoredMux(t, nil)
	stale := m.open()
	old := m.mux(stale, 0, 0)
	p := m.startStep(old, "j1")
	m.log("j1", "before")
	m.waitLog(stale, "j1", "before\n")

	m.e.dropLeader()
	select {
	case <-stale.Leadership().Lost():
	case <-time.After(10 * time.Second):
		t.Fatal("the loss was not noticed")
	}
	next := m.open()
	if next.Leadership().Epoch() <= stale.Leadership().Epoch() {
		t.Fatalf("epoch %d follows %d", next.Leadership().Epoch(), stale.Leadership().Epoch())
	}
	m.log("j1", "after")
	time.Sleep(200 * time.Millisecond) // many polls of the stale watcher
	m.wantLog(next, "j1", "before\n")
	ctx := t.Context()
	if _, err := stale.AppendStepLog(ctx, "j1", "build", 1, []byte("x"), domain.StepLogState{}); !errors.Is(err, domain.ErrLeadershipLost) {
		t.Errorf("stale log writer: %v, want ErrLeadershipLost", err)
	}
	if err := stale.EndStepRun(ctx, "j1", "build", p.Handle().Unit, []byte(`{}`)); !errors.Is(err, domain.ErrLeadershipLost) {
		t.Errorf("stale result: %v, want ErrLeadershipLost", err)
	}
	if err := old.StopCloudTask(ctx, "cloud:test", m.task("j1")); !errors.Is(err, domain.ErrLeadershipLost) {
		t.Errorf("stale stop: %v, want ErrLeadershipLost", err)
	}
	if m.e.rt.Tasks()[0].Stopped {
		t.Error("the stale broker stopped the task")
	}
	old.Close()

	succ := m.mux(next, 0, 0)
	if _, st := succ.Attach(ctx, p.Handle()); st != domain.StepRunning {
		t.Fatalf("the successor attaches with state %v, want running", st)
	}
	m.waitLog(next, "j1", "before\nafter\n")
	if n := len(m.e.rt.Submissions()); n != 1 {
		t.Errorf("%d submissions, want 1", n)
	}
}

// A step's log goes from the provider through the database to immutable objects, at the
// threshold and at the step's end, and every read gets each byte once, across restarts of the
// broker and while the object store fails.
func TestBrokerLogResume(t *testing.T) {
	t.Run("daemon", func(t *testing.T) {
		e := newCloudEnv(t)
		b := e.start("")
		b.ready()
		b.submit("log-1", "")
		e.worker(1)
		lines := func(what string, n int) string {
			var sb strings.Builder
			for i := range n {
				fmt.Fprintf(&sb, "%s line %06d 0123456789012345678901234567890123456789\n", what, i)
			}
			return sb.String()
		}
		text := lines("build", 3000) // more than two segments of 64 KiB
		e.waitFor("the first step runs", func() bool { return strings.Contains(b.stepLog("log-1", "build"), "build starts") })
		e.st.FailNext(cloudfake.OpUpload, errors.New("object store: try again"))
		e.openGate("build", text)
		e.waitFor("a segment is in the object store while the job runs", func() bool {
			return e.count(`SELECT count(*) FROM %s.cloud_step_log_segments`) > 0
		})
		e.waitFor("the second step runs", func() bool { return strings.Contains(b.stepLog("log-1", "test"), "test starts") })
		if err := b.halt(); err != nil { // the step goes on without a broker
			t.Fatalf("stop the broker: %v", err)
		}
		e.openGate("test", "second\n")
		b = e.start("")
		b.ready()
		b.waitDone("log-1")
		if got, want := b.stepLog("log-1", "build"), "build starts\n"+text+"build ends\n"; got != want {
			t.Errorf("the build log has %d bytes, want %d; equal prefix %d", len(got), len(want), samePrefix(got, want))
		}
		if got, want := b.stepLog("log-1", "test"), "test starts\nsecond\ntest ends\n"; got != want {
			t.Errorf("test log = %q, want %q", got, want)
		}
		e.waitFor("no log is left in the database", func() bool { return e.count(`SELECT count(*) FROM %s.cloud_step_log_chunks`) == 0 })
		if n := len(e.rt.Submissions()); n != 1 {
			t.Errorf("%d submissions, want 1", n)
		}
	})

	// Around the switch from chunks to a segment: before it is committed, and after.
	t.Run("crash around a segment", func(t *testing.T) {
		for _, committed := range []bool{false, true} {
			t.Run(fmt.Sprintf("committed=%v", committed), func(t *testing.T) {
				var crash sync.Once
				var mx *steprun.Mux
				m := newStoredMux(t, func(commit func() error) error {
					err := errors.New("the broker died")
					crash.Do(func() {
						if committed {
							if cerr := commit(); cerr != nil {
								t.Error(cerr)
							}
						}
						mx.Close() // the watcher ends here
					})
					return err
				})
				s := m.open()
				mx = m.mux(s, 64, 0)
				p := m.startStep(mx, "j1")
				want := ""
				for i := range 20 {
					line := fmt.Sprintf("line %02d 0123456789", i)
					m.log("j1", line)
					want += line + "\n"
				}
				m.e.waitFor("a segment was uploaded", func() bool { return len(m.segments()) > 0 })
				<-p.Done()
				m.wantLog(s, "j1", want[:m.length(s, "j1")]) // whatever was read is there once
				_ = s.Close()

				m.onCommit = nil
				s = m.open()
				mx = m.mux(s, 64, 0)
				if _, st := mx.Attach(t.Context(), p.Handle()); st != domain.StepRunning {
					t.Fatalf("state %v after the restart, want running", st)
				}
				m.log("j1", "last")
				want += "last\n"
				m.waitLog(s, "j1", want)
				for off := range len(want) { // from every offset, in segments and after them
					if got := m.read(s, "j1", int64(off), 7); got != want[off:min(off+7, len(want))] {
						t.Fatalf("read at %d = %q", off, got)
					}
				}
			})
		}
	})

	t.Run("store down", func(t *testing.T) {
		m := newStoredMux(t, nil)
		s := m.open()
		m.startStepOn(s, 16, 0, "j1")
		for range 5 {
			m.e.st.FailNext(cloudfake.OpUpload, errors.New("503"))
		}
		m.log("j1", "0123456789", "0123456789", "0123456789")
		want := strings.Repeat("0123456789\n", 3)
		m.waitLog(s, "j1", want) // served from the chunks while nothing can be uploaded
		m.e.waitFor("the log has moved", func() bool { return len(m.segments()) > 0 && m.backlog(s) < 16 })
		m.wantLog(s, "j1", want)
	})

	// The database holds at most the bound over all steps; the provider keeps the rest until
	// the store answers again, and nothing is lost.
	t.Run("backpressure", func(t *testing.T) {
		const bound = 64
		m := newStoredMux(t, nil)
		s := m.open()
		down := errors.New("503")
		mx := m.startStepOn(s, 32, bound, "j1", "j2")
		for range 400 {
			m.e.st.FailNext(cloudfake.OpUpload, down)
		}
		want := map[string]string{}
		for i := range 30 {
			for _, job := range []string{"j1", "j2"} {
				line := fmt.Sprintf("%s %04d", job, i)
				m.log(job, line)
				want[job] += line + "\n"
				if n := m.backlog(s); n > bound {
					t.Fatalf("%d bytes of logs in the database, the bound is %d", n, bound)
				}
				time.Sleep(time.Millisecond)
			}
		}
		if n := m.length(s, "j1") + m.length(s, "j2"); n > bound {
			t.Errorf("%d bytes were read while the store was down, the bound is %d", n, bound)
		}
		go mx.RunArchiver(t.Context(), 5*time.Millisecond)
		for job, text := range want {
			m.waitLog(s, job, text)
		}
	})

	t.Run("other job", func(t *testing.T) {
		m := newStoredMux(t, nil)
		s := m.open()
		mx := m.startStepOn(s, 8, 0, "j1", "j2")
		m.log("j1", "the secret of j1")
		m.e.waitFor("j1's log has moved", func() bool { return len(m.segments()) > 0 })
		key := "cloud:test/" + m.segments()[0]
		if _, _, err := mx.Object("j1", key); err != nil {
			t.Errorf("the job's own segment: %v", err)
		}
		if _, _, err := mx.Object("j2", key); !errors.Is(err, domain.ErrOutputPath) {
			t.Errorf("another job's segment: %v, want ErrOutputPath", err)
		}
		// a broker of another cluster on the same bucket
		if _, _, err := m.cluster("other").mux(s, 0, 0).Object("j1", key); !errors.Is(err, domain.ErrOutputPath) {
			t.Errorf("another cluster's segment: %v, want ErrOutputPath", err)
		}
	})
}

func samePrefix(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

// brokerStore is the store of a stateless broker.
type brokerStore interface {
	infra.Store
	domain.CloudStepStore
	Leadership() domain.Leadership
	Close() error
}

// storedMux drives steprun's remote runner on the test database, without a daemon.
type storedMux struct {
	t         *testing.T
	e         *cloudEnv
	clusterID string
	// onCommit, when set, stands in for a segment's commit; commit does the real one.
	onCommit func(commit func() error) error
}

// commitHook is a store whose segment commits go through the test.
type commitHook struct {
	brokerStore
	m *storedMux
}

func (c commitHook) CommitStepLogSegment(ctx context.Context, job, step string, seg domain.StepLogSegment) error {
	commit := func() error { return c.brokerStore.CommitStepLogSegment(ctx, job, step, seg) }
	if c.m.onCommit != nil {
		return c.m.onCommit(commit)
	}
	return commit()
}

func newStoredMux(t *testing.T, onCommit func(commit func() error) error) *storedMux {
	t.Helper()
	db, schema, dsn := testSchema(t)
	e := &cloudEnv{t: t, db: db, schema: schema, dsn: dsn, rt: &provider{Runtime: cloudfake.NewRuntime("test")}, st: cloudfake.NewStore()}
	return &storedMux{t: t, e: e, clusterID: "c1", onCommit: onCommit}
}

func (m *storedMux) cluster(id string) *storedMux {
	return &storedMux{t: m.t, e: m.e, clusterID: id}
}

// open takes the leadership.
func (m *storedMux) open() brokerStore {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(m.t.Context(), 30*time.Second)
	defer cancel()
	s, err := postgres.Open(ctx, m.e.dsn, slog.New(slog.DiscardHandler))
	if err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(func() { _ = s.Close() })
	for _, id := range []string{"j1", "j2"} {
		if _, err := s.GetJob(ctx, id); errors.Is(err, domain.ErrNotFound) {
			if err := s.CreateJob(ctx, &domain.Job{ID: id, Owner: "o"}); err != nil {
				m.t.Fatal(err)
			}
		}
	}
	return s
}

// mux is a broker's step runner on s.
func (m *storedMux) mux(s brokerStore, segment, backlog int64) *steprun.Mux {
	stored := &steprun.Stored{Steps: commitHook{s, m}, SegmentBytes: segment, MaxBacklog: backlog}
	r := &steprun.RemoteRunner{Pool: "test", Runtime: m.e.rt, Store: m.e.st, Prefix: "nexus", ClusterID: m.clusterID, Stored: stored,
		Poll: 2 * time.Millisecond, AdoptWait: 100 * time.Millisecond, LogGrace: 20 * time.Millisecond, Logger: slog.New(slog.DiscardHandler)}
	mx := &steprun.Mux{NoLocal: true, Remote: map[string]*steprun.RemoteRunner{"test": r}, Stored: stored}
	m.t.Cleanup(mx.Close)
	return mx
}

func (m *storedMux) task(job string) string { return steprun.CloudTaskName(m.clusterID, job) }

// startStep starts the one step of a job's task and its stager's first marker.
func (m *storedMux) startStep(mx *steprun.Mux, job string) domain.StepProcess {
	m.t.Helper()
	p, err := mx.Start(m.t.Context(), domain.StepCommand{JobID: job, Runtime: "cloud:test", Image: "registry.example.com/team/app" + testDigest,
		LogPath: "/nexus-stateless/" + job + "/build.log", StatusPath: "/nexus-stateless/" + job + "/build.status.json",
		Step: "build",
		Remote: &domain.RemotePlan{TaskName: m.task(job), Steps: []domain.RemoteStep{{Name: "build", Argv: []string{"true"}, Timeout: time.Minute}},
			Timeout: time.Minute, MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20, Source: &domain.CloudSource{Key: "src", SHA256: strings.Repeat("a", 64), Bytes: 1}}})
	if err != nil {
		m.t.Fatal(err)
	}
	_ = m.e.rt.Start(m.task(job))
	m.log(job, m.marker(job))
	return p
}

// marker is the line with which the stager starts the step's output.
func (m *storedMux) marker(job string) string {
	m.t.Helper()
	b, _ := m.e.st.Get("nexus/" + m.clusterID + "/" + m.task(job) + "/manifest.json")
	mf, err := cloudstage.DecodeManifest(bytes.NewReader(b))
	if err != nil {
		m.t.Fatalf("manifest of %s (objects %q): %v", job, m.e.st.Keys(), err)
	}
	return cloudstage.MarkerLine(mf.Nonce, cloudstage.MarkerStart, 0, 0)
}

func (m *storedMux) startStepOn(s brokerStore, segment, backlog int64, jobs ...string) *steprun.Mux {
	m.t.Helper()
	mx := m.mux(s, segment, backlog)
	for _, job := range jobs {
		m.startStep(mx, job)
	}
	return mx
}

func (m *storedMux) log(job string, lines ...string) {
	m.t.Helper()
	if err := m.e.rt.AppendLog(m.task(job), lines...); err != nil {
		m.t.Fatal(err)
	}
}

// segments lists the log segments in the object store.
func (m *storedMux) segments() []string {
	var out []string
	for _, k := range m.e.st.Keys() {
		if strings.Contains(k, "/logs/") {
			out = append(out, k)
		}
	}
	return out
}

func (m *storedMux) backlog(s brokerStore) int64 {
	m.t.Helper()
	n, err := s.StepLogBacklog(m.t.Context())
	if err != nil {
		m.t.Fatal(err)
	}
	return n
}

func (m *storedMux) length(s brokerStore, job string) int64 {
	m.t.Helper()
	l, err := s.StepLog(m.t.Context(), job, "build")
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		m.t.Fatal(err)
	}
	return l.Bytes
}

func (m *storedMux) read(s brokerStore, job string, off, n int64) string {
	m.t.Helper()
	if m.length(s, job) == 0 {
		return ""
	}
	got, err := cloudresults.Store{Index: s, Objects: m.mux(s, 0, 0)}.Read(m.t.Context(), job, "build.log", domain.OutputQuery{Offset: off, MaxBytes: n})
	if err != nil {
		m.t.Fatalf("read the log of %s at %d: %v", job, off, err)
	}
	return string(got.Data)
}

func (m *storedMux) wantLog(s brokerStore, job, want string) {
	m.t.Helper()
	if got := m.read(s, job, 0, 1<<20); got != want {
		m.t.Errorf("log of %s = %q, want %q", job, got, want)
	}
}

func (m *storedMux) waitLog(s brokerStore, job, want string) {
	m.t.Helper()
	m.e.waitFor("the log of "+job+" is complete", func() bool { return m.length(s, job) >= int64(len(want)) })
	m.wantLog(s, job, want)
}

// watchDirs reports every change inside dirs, also of files that are gone again. It sees what
// a process with rights over the unwritable directories (root, in some CI) could still do.
func watchDirs(t *testing.T, dirs ...string) (changes func() []string) {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	for _, d := range dirs {
		if _, err := unix.InotifyAddWatch(fd, d, unix.IN_CREATE|unix.IN_MODIFY|unix.IN_DELETE|unix.IN_MOVED_TO|unix.IN_MOVED_FROM); err != nil {
			t.Fatal(err)
		}
	}
	return func() (out []string) {
		buf := make([]byte, 64<<10)
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		for n > unix.SizeofInotifyEvent {
			size := int(buf[12]) | int(buf[13])<<8 // the length of the name
			out = append(out, strings.TrimRight(string(buf[unix.SizeofInotifyEvent:unix.SizeofInotifyEvent+size]), "\x00"))
			buf, n = buf[unix.SizeofInotifyEvent+size:], n-unix.SizeofInotifyEvent-size
		}
		return out
	}
}

// The watch sees a file that is gone again.
func TestWatchDirsSeesTemporaryFiles(t *testing.T) {
	dir := t.TempDir()
	changes := watchDirs(t, dir)
	if c := changes(); len(c) != 0 {
		t.Fatalf("changes before any: %q", c)
	}
	f, err := os.CreateTemp(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Close(), os.Remove(f.Name())); err != nil {
		t.Fatal(err)
	}
	if c := changes(); !slices.Contains(c, filepath.Base(f.Name())) {
		t.Errorf("changes = %q, want %s", c, filepath.Base(f.Name()))
	}
}

// lockDisk points every directory a program may write to by default at ones that cannot be
// written, and returns a check that nothing was.
func lockDisk(t *testing.T, base string) (check func()) {
	t.Helper()
	root := filepath.Join(base, "host")
	dirs := []string{root}
	for name, vars := range map[string][]string{"tmp": {"TMPDIR"}, "home": {"HOME"}, "data": {"XDG_DATA_HOME"}, "config": {"XDG_CONFIG_HOME"},
		"state": {"XDG_STATE_HOME"}, "cache": {"XDG_CACHE_HOME"}, "run": {"XDG_RUNTIME_DIR"}, "cwd": nil} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, dir)
		for _, v := range vars {
			t.Setenv(v, dir)
		}
	}
	t.Chdir(filepath.Join(root, "cwd"))
	for _, d := range slices.Backward(dirs) {
		if err := os.Chmod(d, 0o500); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range dirs {
			_ = os.Chmod(d, 0o700)
		}
	})
	changes := watchDirs(t, dirs...)
	return func() {
		t.Helper()
		if c := changes(); len(c) > 0 {
			t.Errorf("the host's disk was written to: %q", c)
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				t.Errorf("on the host's disk: %s, %v", path, err)
			}
			return nil
		})
		if _, err := os.Lstat((&config.Config{Stateless: true}).ResultsDir()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the name for the results exists on the disk: %v", err)
		}
	}
}

// A stateless broker writes nothing to the host's disk: no file, no directory and no temporary
// file, from a job's submission over a restart to the reading of its results.
func TestCloudModeZeroHostDisk(t *testing.T) {
	t.Run("lifecycle", func(t *testing.T) {
		e := newCloudEnv(t)
		policy := filepath.Join(e.dir, "policy.hujson")
		if err := os.WriteFile(policy, []byte(`{"nexus": [{"principals": ["alice", "bob"], "capabilities": ["build:submit"]}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		check := lockDisk(t, e.dir)
		auth := fmt.Sprintf("  auth: {policy_file: %q}\n", policy)
		b := e.start(auth)
		b.ready()

		var hookMu sync.Mutex
		var events []string
		hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			hookMu.Lock()
			events = append(events, string(body))
			hookMu.Unlock()
		}))
		defer hook.Close()
		b.must("POST", "/v1/admin/webhooks", "", fmt.Sprintf(`{"url":%q,"events":["job.finished"]}`, hook.URL))

		keys := map[string]string{}
		for _, who := range []string{"alice", "bob"} {
			var k struct{ Token string }
			if err := json.Unmarshal([]byte(b.must("POST", "/v1/admin/keys", "", fmt.Sprintf(`{"identity":%q}`, who))), &k); err != nil || k.Token == "" {
				t.Fatalf("key of %s: %v", who, err)
			}
			keys[who] = k.Token
		}
		for _, r := range []struct{ method, path, body string }{{"GET", "/v1/bundles", ""}, {"PUT", "/v1/bundles/tool", "x"}, {"POST", "/v1/images/import", "x"}} {
			if code, body, _ := b.call(r.method, r.path, "", r.body); code/100 == 2 {
				t.Errorf("%s %s = %d %s, want a refusal", r.method, r.path, code, body)
			}
		}

		// "embedded": the caller on the broker's own machine; "connected": one with a key
		b.submit("embedded", "")
		e.worker(1)
		e.waitFor("the first job runs", func() bool { return strings.Contains(b.stepLog("embedded", "build"), "build starts") })
		b.submit("connected", keys["alice"])
		e.worker(2)
		if err := b.halt(); err != nil {
			t.Fatalf("stop the broker: %v", err)
		}
		check()
		b = e.start(auth)
		b.ready()
		e.openGate("build", "built\n")
		e.openGate("test", "tested\n")
		for id, key := range map[string]string{"embedded": "", "connected": keys["alice"]} {
			b.waitDone(id)
			if got, want := b.must("GET", "/v1/jobs/"+id+"/steps/2/log", key, ""), "build starts\nbuilt\nbuild ends\n"; got != want {
				t.Errorf("%s: log = %q, want %q", id, got, want)
			}
			if got := b.must("GET", "/v1/jobs/"+id+"/files/content?path=artifacts/target/release/cli", key, ""); got != "cloud-built-bin!" {
				t.Errorf("%s: output = %q", id, got)
			}
			if got := b.must("GET", "/v1/jobs/"+id+"/artifacts/content?name=target/release/cli", key, ""); got != "cloud-built-bin!" {
				t.Errorf("%s: artifact = %q", id, got)
			}
			if got := b.must("GET", "/v1/jobs/"+id+"/files/content?path=artifacts/reports/test.xml", key, ""); got != "<ok/>\n" {
				t.Errorf("%s: report = %q", id, got)
			}
			if got := b.must("GET", "/v1/jobs/"+id, key, ""); !strings.Contains(got, `"wall_s"`) {
				t.Errorf("%s has no spans: %s", id, got)
			}
			for _, path := range []string{"", "/steps/2/log", "/files/content?path=02-build.log", "/files/content?path=artifacts/target/release/cli", "/artifacts/content?name=target/release/cli"} {
				if code, body, _ := b.call("GET", "/v1/jobs/"+id+path, keys["bob"], ""); code != http.StatusForbidden {
					t.Errorf("bob reads %s%s: %d %s, want 403", id, path, code, body)
				}
			}
		}
		if n := len(e.rt.Submissions()); n != 2 {
			t.Errorf("%d submissions, want 2", n)
		}
		e.waitFor("both webhooks arrived", func() bool { hookMu.Lock(); defer hookMu.Unlock(); return len(events) >= 2 })
		for _, k := range e.st.Keys() { // the tasks' own objects and the sources are gone
			if !strings.Contains(k, "/results/") || strings.Contains(k, "/source/") {
				t.Errorf("left in the object store: %s", k)
			}
		}
		if err := b.halt(); err != nil {
			t.Fatalf("stop the broker: %v", err)
		}
		check()
	})

	t.Run("local disk refused", func(t *testing.T) {
		check := lockDisk(t, t.TempDir())
		yes := true
		for name, change := range map[string]func(c *config.Config){
			"local workloads": func(c *config.Config) { c.LocalWorkloads = &yes },
			"sqlite":          func(c *config.Config) { c.DB = filepath.Join(os.Getenv("XDG_DATA_HOME"), "nexus.db") },
			"consensus": func(c *config.Config) {
				c.Cluster = &config.ClusterConfig{Consensus: &config.ConsensusConfig{Enabled: true}}
			},
			"ntfy sink":      func(c *config.Config) { c.Ntfy.SinkFile = "/tmp/sink" },
			"results root":   func(c *config.Config) { c.ResultsRoot = "/tmp/results" },
			"workspace root": func(c *config.Config) { c.Builds = &config.BuildsConfig{WorkspaceRoot: "/tmp/ws"} },
			"containerd":     func(c *config.Config) { c.Runner.ContainerSocket = "/run/containerd/containerd.sock" },
			"policy cache":   func(c *config.Config) { c.Auth = &config.AuthConfig{PolicyCacheFile: "/tmp/policy"} },
		} {
			no := false
			cfg := &config.Config{Stateless: true, LocalWorkloads: &no, DB: "postgres://nobody@127.0.0.1:1/none"}
			if err := cfg.CheckStateless(); err != nil {
				t.Fatalf("without a change: %v", err)
			}
			change(cfg)
			if err := RunWithOptions(t.Context(), cfg, "test", Options{}); !errors.Is(err, config.ErrStateless) {
				t.Errorf("%s: %v, want ErrStateless", name, err)
			}
		}
		check()
	})

	// The same build on a broker with a disk: SQLite, logs and outputs as files, and bundles.
	t.Run("self-hosted", func(t *testing.T) {
		e := newCloudEnv(t)
		b := e.startSelfHosted()
		b.ready()
		b.must("PUT", "/v1/bundles/tool", "", "x")
		b.submit("files", "")
		e.worker(1)
		e.openGate("build", "built\n")
		e.openGate("test", "tested\n")
		b.waitDone("files")
		for name, want := range map[string]string{"02-build.log": "build starts\nbuilt\nbuild ends\n", "artifacts/target/release/cli": "cloud-built-bin!"} {
			if got, err := os.ReadFile(filepath.Join(e.dir, "results", "files", name)); err != nil || string(got) != want {
				t.Errorf("%s = %q, %v; want %q", name, got, err, want)
			}
		}
		for _, name := range []string{"self.db", "bundles"} {
			if _, err := os.Stat(filepath.Join(e.dir, name)); err != nil {
				t.Error(err)
			}
		}
	})
}
