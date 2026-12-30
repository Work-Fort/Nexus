// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isogate"
)

// pipeRuntime runs a workload over real synchronous pipes, as containerd does.
type pipeRuntime struct {
	*fakeRuntime
	silent bool // never report
	hang   bool // never exit
	task   *pipeTask
}

type pipeTask struct {
	*ctrTask
	exit   chan error
	killed atomic.Bool
}

func (t *pipeTask) Kill(context.Context) error { t.killed.Store(true); return nil }
func (t *pipeTask) Wait(ctx context.Context) (int, error) {
	select {
	case err := <-t.exit:
		return 0, err
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

func (r *pipeRuntime) Start(context.Context, TaskSpec) (Task, error) {
	framed, err := isogate.FrameReport(r.report)
	if err != nil {
		return nil, err
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	r.task = &pipeTask{
		ctrTask: &ctrTask{digest: r.digest, stdin: inW, stdout: outR, pipes: []io.Closer{inW, inR, outW, outR}},
		exit:    make(chan error, 1),
	}
	task := r.task
	go func() {
		if r.silent {
			return
		}
		if _, err := io.WriteString(outW, framed); err != nil {
			return
		}
		if _, err := bufio.NewReader(inR).ReadString('\n'); err != nil || r.hang {
			return
		}
		_, err := outW.Write(make([]byte, 512<<10))
		task.exit <- err
	}()
	return task, nil
}

func pipeLaunch(t *testing.T, silent, hang bool) (*Launcher, *pipeRuntime, *Sandbox) {
	t.Helper()
	l, rt, _ := newTest(t, "qemu", passVerify)
	pr := &pipeRuntime{fakeRuntime: rt, silent: silent, hang: hang}
	l.cfg.Runtime = pr
	l.cfg.ReportTimeout = 200 * time.Millisecond
	sb, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok")
	if err != nil {
		t.Fatal(err)
	}
	return l, pr, sb
}

func assertClosed(t *testing.T, task *pipeTask) {
	t.Helper()
	if _, err := task.stdin.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("stdin open", err)
	}
	if _, err := task.stdout.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("stdout open", err)
	}
}

func teardownClean(t *testing.T, l *Launcher) {
	t.Helper()
	ok, err := Ops{L: l, Verifier: &fakeVerifier{ok: true}}.Teardown(context.Background(), "job-1", "g-1")
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestSustainedStdoutDoesNotDeadlock(t *testing.T) {
	l, pr, sb := pipeLaunch(t, false, false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, _, err := sb.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sb.Release(ctx, "tok"); err != nil {
		t.Fatal(err)
	}
	if err := sb.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, pr.task)
	teardownClean(t, l)
}

func TestReportTimeoutKillsAndCloses(t *testing.T) {
	l, pr, sb := pipeLaunch(t, true, false)
	if _, _, err := sb.Verify(context.Background()); err == nil || !pr.task.killed.Load() {
		t.Fatal("not killed", err)
	}
	assertClosed(t, pr.task)
	teardownClean(t, l)
}

func TestWaitTimeoutKillsAndCloses(t *testing.T) {
	l, pr, sb := pipeLaunch(t, false, true)
	if _, _, err := sb.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sb.Release(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := sb.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) || !pr.task.killed.Load() {
		t.Fatal("not killed", err)
	}
	assertClosed(t, pr.task)
	teardownClean(t, l)
}

func TestListeners(t *testing.T) {
	ctx := context.Background()
	l, _, _ := newTest(t, "qemu", passVerify)
	ns := &dirNetNS{root: t.TempDir()}
	l.cfg.NetNS = ns
	obs := Listeners{L: l}
	sb, err := l.Launch(ctx, "job-1", "g-1", step, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := obs.OpenListeners(ctx, "g-1"); n != 1 || err != nil {
		t.Fatal("live sandbox not counted", n, err)
	}
	if err := sb.Kill(ctx); err != nil {
		t.Fatal(err)
	}
	// Killed but never observed: closed stdio and no path prove nothing.
	if _, err := obs.OpenListeners(ctx, "g-1"); err == nil {
		t.Fatal("unobserved netns reported clean")
	}
	if err := os.WriteFile(filepath.Join(ns.root, "g-1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := obs.OpenListeners(ctx, "g-1"); err == nil {
		t.Fatal("present netns reported clean")
	}
	ns.root = filepath.Join(ns.root, "g-1") // Lstat fails with ENOTDIR
	if _, err := obs.OpenListeners(ctx, "g-2"); err == nil {
		t.Fatal("stat error reported clean")
	}
}
