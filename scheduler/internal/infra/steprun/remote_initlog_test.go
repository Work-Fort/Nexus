package steprun

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A task whose main container never ran (the stager init container failed) gets
// the init container's log copied into the step's log, beside the provider's error.
func TestRemoteCopiesInitLogWhenMainNeverRan(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	if err := f.rt.AppendInitLog(task, "nexus-stager: fetch manifest: HTTP 403"); err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Finish(task, rootdomain.ExitRecord{ExitCode: 1, Error: "Task failed to start: stager init exited 2"}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	if d := p.(*remoteProc).Detail(); d != "Task failed to start: stager init exited 2" {
		t.Fatalf("detail = %q", d)
	}
	b, _ := os.ReadFile(c.LogPath)
	if want := initLogHeader + "nexus-stager: fetch manifest: HTTP 403\n"; string(b) != want {
		t.Fatalf("log = %q, want %q", b, want)
	}
}

// Once the main container has run the stager (a marker was read), the init log is
// not copied: the step's own lines say what happened.
func TestRemoteSkipsInitLogWhenMainRan(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 1)
	c.StepIndex = 0
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	if err := f.rt.AppendInitLog(task, "nexus-stager: init done"); err != nil {
		t.Fatal(err)
	}
	if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "crash"); err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Finish(task, rootdomain.ExitRecord{ExitCode: 139, Error: "Essential container in task exited"}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	if b, _ := os.ReadFile(c.LogPath); string(b) != "crash\n" {
		t.Fatalf("log = %q", b)
	}
}

// statusLayout is the step file layout Attach expects: <name>.log beside <name>.status.json.
func statusLayout(f *remoteFixture, c *domain.StepCommand) {
	c.StatusPath = filepath.Join(f.dir, "steps", "build.status.json")
	c.LogPath = filepath.Join(f.dir, "steps", "build.log")
}

// A daemon restart in the middle of a step: the next daemon carries on from the saved
// cursor and the saved place in the step's marker frame, so the rest of the step's log
// is kept and nothing is written twice.
func TestRemoteLogResumesAfterRestart(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	statusLayout(f, &c)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "one"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "first line", func() bool {
		b, _ := os.ReadFile(c.LogPath)
		return string(b) == "one\n"
	})
	eventually(t, "saved log state", func() bool {
		b, err := os.ReadFile(logStatePath(c.LogPath))
		var st remoteLogState
		return err == nil && json.Unmarshal(b, &st) == nil && st.Cursor == "2" && st.InStep
	})
	f.r.Close() // the daemon stops; the task runs on
	waitDone(t, p)

	if err := f.rt.AppendLog(task, "two", cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 0)); err != nil {
		t.Fatal(err)
	}
	st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
	f.store.Put(f.r.JobPrefix(task)+stepKey(0), st)

	r2 := &RemoteRunner{Pool: f.r.Pool, Runtime: f.r.Runtime, Store: f.r.Store, Prefix: f.r.Prefix, ClusterID: f.r.ClusterID,
		Poll: f.r.Poll, AdoptWait: f.r.AdoptWait, LogGrace: f.r.LogGrace, Now: f.r.Now, Sleep: f.r.Sleep}
	p2, state := r2.Attach(context.Background(), domain.StepHandle{Unit: CloudUnit(testPool, task, 0), Status: c.StatusPath})
	if state != domain.StepRunning {
		t.Fatalf("attach state = %v", state)
	}
	waitDone(t, p2)
	if b, _ := os.ReadFile(c.LogPath); string(b) != "one\ntwo\n" {
		t.Fatalf("log = %q", b)
	}
	if _, err := os.Stat(logStatePath(c.LogPath)); !os.IsNotExist(err) {
		t.Fatalf("log state left after the step ended: %v", err)
	}
}

// Without a saved state (an older daemon, or one that stopped before saving), the
// attach reads the stream again from its start into an emptied log; lines written
// after the saved state are cut off and read again.
func TestRemoteLogResumeRescansOrTrims(t *testing.T) {
	for name, saved := range map[string]*remoteLogState{
		"no state":      nil,
		"written later": {Cursor: "2", Size: int64(len("one\n")), Read: 1, InStep: true, SawMarker: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRemoteFixture(t)
			c := f.command(t, 0)
			statusLayout(f, &c)
			task := c.Remote.TaskName
			nonce := strings.Repeat("ab", 16)
			mb, _ := json.Marshal(map[string]string{"nonce": nonce}) // all a resuming daemon reads of it
			f.store.Put(f.r.JobPrefix(task)+stageManifest, mb)
			f.rt.InjectTask(rootdomain.WorkloadSpec{ID: task, Runtime: f.r.kind()})
			if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "one", "two",
				cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 0)); err != nil {
				t.Fatal(err)
			}
			st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
			f.store.Put(f.r.JobPrefix(task)+stepKey(0), st)
			// What the earlier daemon left: "one" saved, "two" written after the save.
			if err := os.MkdirAll(filepath.Dir(c.LogPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(c.LogPath, []byte("one\ntwo\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if saved != nil {
				b, _ := json.Marshal(saved)
				if err := os.WriteFile(logStatePath(c.LogPath), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			p, state := f.r.Attach(context.Background(), domain.StepHandle{Unit: CloudUnit(testPool, task, 0), Status: c.StatusPath})
			if state != domain.StepRunning {
				t.Fatalf("attach state = %v", state)
			}
			waitDone(t, p)
			if b, _ := os.ReadFile(c.LogPath); string(b) != "one\ntwo\n" {
				t.Fatalf("log = %q", b)
			}
		})
	}
}
