package service_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// jmach wraps the fake machine with a clock that moves one second per reading, a zone, and
// a record of the journal captures. Its captures call through to the fake machine unless
// failWith is set.
type jmach struct {
	domain.Machine
	mu       sync.Mutex
	nows     []string
	captures []jcall
	failWith error
}

type jcall struct {
	unit, since, until, dest string
	limit                    int64
	nowsBefore               int // the clock readings made before this call
}

func (m *jmach) Now(context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := time.Date(2030, 5, 4, 10, 0, 0, 0, time.UTC).Add(time.Duration(len(m.nows)) * time.Second).Format("2006-01-02 15:04:05")
	m.nows = append(m.nows, s)
	return s, nil
}

func (m *jmach) Zone(context.Context) (string, error) { return "+02:00", nil }

func (m *jmach) ServerJournal(ctx context.Context, unit, since, until, dest string, limit int64) (domain.ServerJournalResult, error) {
	m.mu.Lock()
	m.captures = append(m.captures, jcall{unit, since, until, dest, limit, len(m.nows)})
	fail := m.failWith
	m.mu.Unlock()
	if fail != nil {
		return domain.ServerJournalResult{}, fail
	}
	return m.Machine.ServerJournal(ctx, unit, since, until, dest, limit)
}

func (m *jmach) calls() []jcall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]jcall{}, m.captures...)
}

func (m *jmach) now(i int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nows[i]
}

// rfc turns a machine time of jmach into the record's RFC 3339 form.
func rfc(stamp string) string { return domain.StampRFC3339(stamp, "+02:00") }

func journalEnv(t *testing.T) (*env, *jmach) {
	t.Helper()
	e := newEnv(t)
	m := &jmach{Machine: e.mach}
	e.mach = m
	e.cfg.ServerJournal, e.cfg.ServerUnit, e.cfg.ServerJournalMaxMiB = true, "gufo.service", 256
	e.build()
	return e, m
}

// A job that restarts the server: the window starts when the install began (the time taken
// right before the restart), so the model load is inside it. It ends at the job's end, with
// the machine's next second, and the capture asks for the server's unit and the job's file.
func TestServerJournalWindowStartsAtTheRestart(t *testing.T) {
	t.Parallel()
	e, m := journalEnv(t)
	e.add("r1", ram16, 5)
	e.runAll()
	j := e.job("r1")
	eq(t, "state", j.State, domain.JobDone)
	rec := j.Run.ServerJournal
	if rec == nil {
		t.Fatal("no server_journal on the record")
	}
	eq(t, "load_in_window", rec.LoadInWindow, true)
	eq(t, "since", rec.Since, rfc(m.now(0)))
	calls := m.calls()
	eq(t, "captures", len(calls), 1)
	c := calls[0]
	eq(t, "unit", c.unit, "gufo.service")
	eq(t, "since argument", c.since, m.now(0))
	// the end is the clock reading of the capture, plus the one second that keeps the last lines
	last := m.now(c.nowsBefore - 1)
	want, _ := domain.StampAdd(last, time.Second)
	eq(t, "until argument", c.until, want)
	eq(t, "until", rec.Until, rfc(want))
	eq(t, "dest", c.dest, filepath.Join(e.cfg.ResultsRoot, "r1", "server-journal.log.zst"))
	eq(t, "limit", c.limit, int64(256)<<20)
	eq(t, "path", rec.Path, "server-journal.log.zst")
	eq(t, "truncated", rec.Truncated, false)
	eq(t, "error", rec.Error, "")
	if _, err := os.Stat(c.dest); err != nil {
		t.Errorf("the file is not there: %v", err)
	}
	// the capture is before the restore: the baseline restore (queue empty) reads the clock later
	if n := len(m.nows); n <= c.nowsBefore {
		t.Errorf("no clock reading after the capture (%d readings, capture at %d): the restore came first?", n, c.nowsBefore)
	}
}

// A job that finds its server installed and answering does not restart it: the window starts
// when its steps are about to start, and says no load happened.
func TestServerJournalWindowOfAReusedServerHasNoLoad(t *testing.T) {
	t.Parallel()
	e, m := journalEnv(t)
	e.add("a1", ram16, 5)
	e.add("a2", ram16, 4)
	e.runAll()
	a1, a2 := e.job("a1"), e.job("a2")
	eq(t, "a1 restarted", a1.Run.Restarted, true)
	eq(t, "a2 restarted", a2.Run.Restarted, false)
	eq(t, "a1 load", a1.Run.ServerJournal.LoadInWindow, true)
	eq(t, "a2 load", a2.Run.ServerJournal.LoadInWindow, false)
	calls := m.calls()
	eq(t, "captures", len(calls), 2)
	// the first clock reading after a1's capture is a2's start
	eq(t, "a2 since argument", calls[1].since, m.now(calls[0].nowsBefore))
	eq(t, "a2 since", a2.Run.ServerJournal.Since, rfc(calls[1].since))
	if a2.Run.ServerJournal.Since < a1.Run.ServerJournal.Until { // until is exclusive: touching windows are fine
		t.Errorf("the windows overlap: %s < %s", a2.Run.ServerJournal.Since, a1.Run.ServerJournal.Until)
	}
}

// A daemon that stops mid-job and starts again closes the window it opened: the capture
// uses the original start, and the record still says the window holds a load.
func TestServerJournalAfterADaemonRestartKeepsTheStart(t *testing.T) {
	t.Parallel()
	e, m := journalEnv(t)
	e.add("k1", ram16, 0, "--spans", "4", "--sleep", "0.5")
	firstSpan := func() bool {
		d, err := e.svc.Get(context.Background(), "k1")
		return err == nil && len(d.Spans) >= 1
	}
	e.run(firstSpan, nil)
	k1 := e.job("k1")
	eq(t, "state after the stop", k1.State, domain.JobRunning)
	open := k1.Run.ServerJournal
	if open == nil || open.Closed() {
		t.Fatalf("the open window is not on the record: %+v", open)
	}
	eq(t, "no capture yet", len(m.calls()), 0)
	first := open.Since

	e.build()
	e.runAll()
	k1 = e.job("k1")
	eq(t, "state", k1.State, domain.JobDone)
	eq(t, "resumes", k1.Run.Resumes, 1)
	rec := k1.Run.ServerJournal
	eq(t, "since after the restart", rec.Since, first)
	eq(t, "load", rec.LoadInWindow, true)
	calls := m.calls()
	eq(t, "captures", len(calls), 1)
	eq(t, "since argument", calls[0].since, m.now(0))
	if rec.Until == "" || rec.Path == "" {
		t.Errorf("the capture did not close the window: %+v", rec)
	}
}

// A failed capture is on the record, in the metrics, and does not fail the job.
func TestServerJournalFailureDoesNotFailTheJob(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"journal_failed", "zstd_missing", "write_failed"} {
		t.Run(code, func(t *testing.T) {
			e, m := journalEnv(t)
			rc := &countRec{}
			e.rec = rc
			e.build()
			m.failWith = &domain.CaptureError{Code: code}
			e.add("f1", ram16, 5)
			e.runAll()
			j := e.job("f1")
			eq(t, "state", j.State, domain.JobDone)
			eq(t, "job error", j.Error, "")
			rec := j.Run.ServerJournal
			eq(t, "error", rec.Error, code)
			eq(t, "path", rec.Path, "")
			eq(t, "bytes", rec.Bytes, int64(0))
			if rec.Since == "" || rec.Until == "" {
				t.Errorf("the window is not on the record: %+v", rec)
			}
			eq(t, "metric", rc.get(), "error")
			if !strings.Contains(e.logs.String(), "server journal not saved") {
				t.Error("the failure is not in the log")
			}
		})
	}
	t.Run("an error that is not a capture error", func(t *testing.T) {
		e, m := journalEnv(t)
		m.failWith = errors.New("boom: PRIVATE text")
		e.add("f2", ram16, 5)
		e.runAll()
		j := e.job("f2")
		eq(t, "state", j.State, domain.JobDone)
		eq(t, "error", j.Run.ServerJournal.Error, "journal_failed") // free text never reaches the record
	})
}

// The cap reaches the machine in bytes; output cut there is kept and recorded.
func TestServerJournalTruncatedAtTheCap(t *testing.T) {
	t.Parallel()
	e, m := journalEnv(t)
	rc := &countRec{}
	e.rec = rc
	e.cfg.ServerJournalMaxMiB = 1
	e.build()
	// 1.5 MiB of lines inside the window: the first reading of the clock is its start
	var sb strings.Builder
	for sb.Len() < 3<<19 {
		fmt.Fprintf(&sb, "2030-05-04 10:00:00 gufo[1]: event=decode tokens_per_s=41.5 %s\n", strings.Repeat("x", 40))
	}
	e.write("journal.log", sb.String())
	e.add("t1", ram16, 5)
	e.runAll()
	j := e.job("t1")
	eq(t, "state", j.State, domain.JobDone)
	rec := j.Run.ServerJournal
	eq(t, "truncated", rec.Truncated, true)
	eq(t, "bytes", rec.Bytes, int64(1<<20))
	eq(t, "error", rec.Error, "")
	eq(t, "limit passed", m.calls()[0].limit, int64(1<<20))
	eq(t, "metric", rc.get(), "truncated")
	st, err := os.Stat(filepath.Join(e.cfg.ResultsRoot, "t1", "server-journal.log.zst"))
	if err != nil || st.Size() != 1<<20 {
		t.Errorf("file: %v %v", st, err)
	}
}

// A journal that fits is recorded as ok, with its size.
func TestServerJournalOKCountsAndSize(t *testing.T) {
	t.Parallel()
	e, _ := journalEnv(t)
	rc := &countRec{}
	e.rec = rc
	e.build()
	e.write("journal.log", "2030-05-04 10:00:00 gufo[1]: event=configured\n2030-05-04 09:00:00 gufo[1]: before the window\n")
	e.add("o1", ram16, 5)
	e.runAll()
	rec := e.job("o1").Run.ServerJournal
	eq(t, "bytes", rec.Bytes, int64(len("2030-05-04 10:00:00 gufo[1]: event=configured\n")))
	eq(t, "metric", rc.get(), "ok")
}

// No capture for a background job, a job with the server stopped, or with the switch off.
func TestServerJournalNotTakenForBackgroundStoppedOrDisabled(t *testing.T) {
	t.Parallel()
	e, m := journalEnv(t)
	e.submit(e.bg("b1", 0))
	e.submit(e.buildDoc("s1", 0))
	e.runAll()
	for _, id := range []string{"b1", "s1"} {
		j := e.job(id)
		eq(t, id+" state", j.State, domain.JobDone)
		if j.Run.ServerJournal != nil {
			t.Errorf("%s has a server_journal: %+v", id, j.Run.ServerJournal)
		}
	}
	eq(t, "captures", len(m.calls()), 0)

	e, m = journalEnv(t)
	e.cfg.ServerJournal = false
	e.build()
	e.add("d1", ram16, 5)
	e.runAll()
	eq(t, "disabled state", e.job("d1").State, domain.JobDone)
	if e.job("d1").Run.ServerJournal != nil || len(m.calls()) != 0 {
		t.Error("a capture was made with server_journal.enabled false")
	}
}

// countRec is a Recorder that keeps the outcomes of the captures.
type countRec struct {
	domain.NoRecorder
	mu  sync.Mutex
	out []string
}

func (c *countRec) ServerJournal(o string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out = append(c.out, o)
}

func (c *countRec) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.out, " ")
}
