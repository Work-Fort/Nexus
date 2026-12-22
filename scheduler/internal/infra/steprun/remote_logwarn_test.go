package steprun

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// logRecorder is a slog.Handler keeping every record.
type logRecorder struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (h *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (h *logRecorder) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.recs = append(h.recs, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *logRecorder) WithGroup(string) slog.Handler      { return h }

// count is how many records have msg (and, when non-empty, an error attribute
// with the text errText).
func (h *logRecorder) count(msg, errText string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.recs {
		if r.Message != msg {
			continue
		}
		if errText == "" {
			n++
			continue
		}
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "error" && a.Value.String() == errText {
				n++
				return false
			}
			return true
		})
	}
	return n
}

func (h *logRecorder) attr(msg, key string) (slog.Value, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.recs {
		if r.Message != msg {
			continue
		}
		var v slog.Value
		found := false
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == key {
				v, found = a.Value, true
				return false
			}
			return true
		})
		return v, found
	}
	return slog.Value{}, false
}

func (h *logRecorder) len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.recs)
}

// emptyReadsLogs wraps the fake's log reads to count those that find nothing.
type emptyReadsLogs struct {
	rootdomain.WorkloadRuntime
	fake  *cloudfake.Runtime
	empty atomic.Int32
}

func (e *emptyReadsLogs) StreamLogs(ctx context.Context, id, cursor string, w io.Writer) (string, error) {
	var n countWriter
	n.w = w
	next, err := e.fake.StreamLogs(ctx, id, cursor, &n)
	if err == nil && n.n == 0 {
		e.empty.Add(1)
	}
	return next, err
}

type countWriter struct {
	w io.Writer
	n int
}

func (c *countWriter) Write(b []byte) (int, error) {
	c.n += len(b)
	return c.w.Write(b)
}

// A step whose log events show up only after a read found the stream empty still
// gets its lines and its end marker, and a normal read logs nothing.
func TestRemoteLogEventsAfterAnEmptyRead(t *testing.T) {
	f := newRemoteFixture(t)
	f.r.LogGrace = time.Hour // fake time; the end marker ends the wait
	rec := &logRecorder{}
	f.r.Logger = slog.New(rec)
	logs := &emptyReadsLogs{WorkloadRuntime: f.rt, fake: f.rt}
	f.r.Runtime = logs
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
	f.store.Put(f.r.JobPrefix(task)+stepKey(0), st)
	eventually(t, "an empty log read", func() bool { return logs.empty.Load() >= 2 })
	if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "hello",
		cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 0)); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	if b, _ := os.ReadFile(c.LogPath); string(b) != "hello\n" {
		t.Fatalf("log = %q", b)
	}
	if !p.(*remoteProc).logs.ended {
		t.Fatal("the step's end marker was not read")
	}
	if n := rec.len(); n != 0 {
		t.Fatalf("a normal read logged %d records", n)
	}
}

// A failing log read is logged once per distinct error, not at every poll.
func TestRemoteLogReadFailuresLoggedOnce(t *testing.T) {
	f := newRemoteFixture(t)
	f.r.LogGrace = time.Hour
	rec := &logRecorder{}
	f.r.Logger = slog.New(rec)
	throttled, denied := errors.New("throttled"), errors.New("access denied")
	for range 5 {
		f.rt.FailNext(cloudfake.OpStreamLogs, throttled)
	}
	for range 3 {
		f.rt.FailNext(cloudfake.OpStreamLogs, denied)
	}
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	const msg = "cloud step log: reading the log failed"
	eventually(t, "both failures logged", func() bool { return rec.count(msg, denied.Error()) > 0 })
	if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "hi",
		cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 0)); err != nil {
		t.Fatal(err)
	}
	st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
	f.store.Put(f.r.JobPrefix(task)+stepKey(0), st)
	waitDone(t, p)
	if b, _ := os.ReadFile(c.LogPath); string(b) != "hi\n" {
		t.Fatalf("log = %q", b)
	}
	if a, b := rec.count(msg, throttled.Error()), rec.count(msg, denied.Error()); a != 1 || b != 1 {
		t.Fatalf("logged throttled %d, denied %d times; want once each", a, b)
	}
	if v, ok := rec.attr(msg, "task"); !ok || v.String() != task {
		t.Fatalf("task attribute = %v, %v", v, ok)
	}
	if v, ok := rec.attr(msg, "step"); !ok || v.Int64() != 0 {
		t.Fatalf("step attribute = %v, %v", v, ok)
	}
}

// A failing nonce lookup (the staged manifest cannot be read) is logged once.
func TestRemoteNonceLookupFailureLoggedOnce(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	p.Stop(context.Background())
	waitDone(t, p)

	// A daemon that did not stage the task reads the nonce from the manifest.
	rec := &logRecorder{}
	r2 := &RemoteRunner{Pool: f.r.Pool, Runtime: f.r.Runtime, Store: f.r.Store, Prefix: f.r.Prefix, ClusterID: f.r.ClusterID,
		Poll: f.r.Poll, AdoptWait: f.r.AdoptWait, LogGrace: time.Hour, Now: f.r.Now, Sleep: f.r.Sleep, Logger: slog.New(rec)}
	task2 := CloudTaskName("cluster1", "job-2")
	f.rt.InjectTask(rootdomain.WorkloadSpec{ID: task2, Runtime: f.r.kind()})
	mb, _ := f.store.Get(f.r.JobPrefix(task) + stageManifest)
	f.store.Put(r2.JobPrefix(task2)+stageManifest, mb)
	unreachable := errors.New("store unreachable")
	for range 4 {
		f.store.FailNext(cloudfake.OpDownload, unreachable)
	}
	status := filepath.Join(f.dir, "status", "job2.status.json")
	p2, state := r2.Attach(context.Background(), domain.StepHandle{Unit: CloudUnit(testPool, task2, 0), Status: status})
	if state != domain.StepRunning {
		t.Fatalf("attach state = %v", state)
	}
	const msg = "cloud step log: marker nonce lookup failed"
	eventually(t, "the failure logged", func() bool { return rec.count(msg, unreachable.Error()) > 0 })
	if err := f.rt.AppendLog(task2, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "two",
		cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 0)); err != nil {
		t.Fatal(err)
	}
	st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
	f.store.Put(r2.JobPrefix(task2)+stepKey(0), st)
	waitDone(t, p2)
	if b, _ := os.ReadFile(filepath.Join(f.dir, "status", "job2.log")); string(b) != "two\n" {
		t.Fatalf("log = %q", b)
	}
	if n := rec.count(msg, unreachable.Error()); n != 1 {
		t.Fatalf("logged %d times; want once", n)
	}
}

// Giving up at LogGrace without the step's end marker is logged once, with the
// bytes read.
func TestRemoteLogGraceGiveUpLogged(t *testing.T) {
	f := newRemoteFixture(t)
	rec := &logRecorder{}
	f.r.Logger = slog.New(rec)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "partial"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the partial line", func() bool {
		b, _ := os.ReadFile(c.LogPath)
		return string(b) == "partial\n"
	})
	st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
	f.store.Put(f.r.JobPrefix(task)+stepKey(0), st)
	waitDone(t, p)
	const msg = "cloud step log: gave up waiting for the step's end marker"
	if n := rec.count(msg, ""); n != 1 {
		t.Fatalf("logged %d times; want once", n)
	}
	want := int64(len(cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0)) + 1 + len("partial\n"))
	if v, ok := rec.attr(msg, "bytes_read"); !ok || v.Int64() != want {
		t.Fatalf("bytes_read = %v, %v; want %d", v, ok, want)
	}
}
