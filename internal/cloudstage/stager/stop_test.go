// SPDX-License-Identifier: Apache-2.0
package stager

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
)

// runInterrupted stages f, runs it, and interrupts the task as by SIGTERM once
// the step has created the file "ready". It returns Run's exit code.
func (f *fixture) runInterrupted(t *testing.T) int {
	t.Helper()
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != 0 {
		t.Fatalf("init = %d: %s", code, f.out)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	done := make(chan int, 1)
	go func() { done <- f.s.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(f.work("ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the step did not get ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel(&InterruptError{Signal: syscall.SIGTERM})
	select {
	case code := <-done:
		return code
	case <-time.After(15 * time.Second):
		t.Fatal("the stager hangs after an interruption")
		return 0
	}
}

func (f *fixture) work(name string) string {
	return filepath.Join(f.s.Root, cloudstage.WorkDir, name)
}

// output returns a file of the uploaded output archive, "" if it is not there.
func (f *fixture) output(t *testing.T, name string) string {
	t.Helper()
	archive, ok := f.store.get("out.tar.zst")
	if !ok {
		t.Fatalf("outputs not uploaded: %s", f.out)
	}
	dir := t.TempDir()
	if _, err := cloudstage.UnpackTarZst(bytes.NewReader(archive), dir, cloudstage.UnpackLimits{MaxTotalBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return string(b)
}

func TestInterruptedStepSavesItsWork(t *testing.T) {
	for name, tc := range map[string]struct {
		script string
		code   int
	}{
		"clean exit": {`trap 'echo saved > ckpt.out; exit 0' TERM; touch ready; while :; do sleep 0.02; done`, exitInterrupted},
		"own code":   {`trap 'echo saved > ckpt.out; exit 9' TERM; touch ready; while :; do sleep 0.02; done`, 9},
		// The outer shell dies of the SIGTERM at once; its child is still saving.
		"child outlives its shell": {`sh -c 'trap "sleep 0.3; echo saved > ckpt.out; exit 0" TERM; touch ready; while :; do sleep 0.02; done'; true`, exitInterrupted},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, sh(tc.script), sh("touch ran.out"))
			f.s.StopGrace = 10 * time.Second
			if code := f.runInterrupted(t); code != tc.code {
				t.Fatalf("run = %d, want %d: %s", code, tc.code, f.out)
			}
			st, ok := f.status(t, 0)
			if !ok || !st.Interrupted || st.Signal != "SIGTERM" || st.ExitCode != tc.code || st.OOMHint || st.TimedOut {
				t.Fatalf("status %+v ok=%v", st, ok)
			}
			if got := f.output(t, "workspace/ckpt.out"); got != "saved\n" {
				t.Fatalf("checkpoint = %q", got)
			}
			if _, ok := f.status(t, 1); ok {
				t.Fatal("a step after the interrupted one was reported")
			}
		})
	}
}

// A step that ignores SIGTERM is killed with its whole process group after the
// grace; that SIGKILL is not mistaken for the memory limit's.
func TestInterruptedStepIgnoringSigtermIsKilled(t *testing.T) {
	f := newFixture(t, sh(`trap '' TERM; sleep 60 & echo $! > pid; touch ready; wait; sleep 60`))
	f.man.Steps[0].StopGraceS = 1
	raw, err := cloudstage.EncodeManifest(f.man)
	if err != nil {
		t.Fatal(err)
	}
	f.store.put("manifest.json", raw)
	start := time.Now()
	if code := f.runInterrupted(t); code != 137 {
		t.Fatalf("run = %d, want 137: %s", code, f.out)
	}
	if d := time.Since(start); d < time.Second || d > 10*time.Second {
		t.Fatalf("killed after %s, want the step's 1s grace", d)
	}
	st, ok := f.status(t, 0)
	if !ok || !st.Interrupted || st.OOMHint || st.TimedOut || st.ExitCode != 137 {
		t.Fatalf("status %+v ok=%v", st, ok)
	}
	b, _ := os.ReadFile(f.work("pid"))
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if !gone(pid) {
		t.Fatal("the step's child survived")
	}
}

// gone reports whether pid ends soon; a zombie nobody reaps counts as ended.
func gone(pid int) bool {
	for range 200 {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || strings.Contains(string(b), ") Z ") {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestTimedOutStepIgnoringSigtermIsKilled(t *testing.T) {
	f := newFixture(t, sh(`trap '' TERM; while :; do sleep 0.02; done`))
	f.s.TimeoutGrace = 100 * time.Millisecond
	f.man.Steps[0].TimeoutS = 1
	raw, _ := cloudstage.EncodeManifest(f.man)
	f.store.put("manifest.json", raw)
	ctx := context.Background()
	if code := f.s.Init(ctx, f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	if code := f.s.Run(ctx); code != exitTimeout {
		t.Fatalf("run = %d, want %d", code, exitTimeout)
	}
	if st, _ := f.status(t, 0); !st.TimedOut || st.Interrupted || st.OOMHint {
		t.Fatalf("status %+v", st)
	}
}

// An interruption while a step's status is being uploaded does not cut the
// upload off, and the step that no longer starts is reported as interrupted.
func TestInterruptedBetweenSteps(t *testing.T) {
	f := newFixture(t, sh("echo one > one.out"), sh("touch ran.out"))
	if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != 0 {
		t.Fatal(f.out)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	f.store.onUpload = func(key string) {
		if key == "steps/0.json" {
			cancel(&InterruptError{Signal: syscall.SIGTERM})
			time.Sleep(50 * time.Millisecond)
		}
	}
	if code := f.s.Run(ctx); code != exitInterrupted {
		t.Fatalf("run = %d, want %d: %s", code, exitInterrupted, f.out)
	}
	if st, ok := f.status(t, 0); !ok || st.ExitCode != 0 || st.Interrupted {
		t.Fatalf("step 0 = %+v ok=%v", st, ok)
	}
	if st, ok := f.status(t, 1); !ok || !st.Interrupted || st.ExitCode != exitInterrupted {
		t.Fatalf("step 1 = %+v ok=%v", st, ok)
	}
	if _, err := os.Stat(f.work("ran.out")); err == nil {
		t.Fatal("step 1 ran after the interruption")
	}
	if got := f.output(t, "workspace/one.out"); got != "one\n" {
		t.Fatalf("output = %q", got)
	}
}

// Steps that all ended before the interruption are done once their outputs are up.
func TestInterruptedAfterTheLastStep(t *testing.T) {
	for name, refuse := range map[string]bool{"uploaded": false, "upload refused": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, sh("echo one > one.out"))
			if code := f.s.Init(context.Background(), f.store.url("manifest.json")); code != 0 {
				t.Fatal(f.out)
			}
			f.store.expired["out.tar.zst"] = refuse
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			f.store.onUpload = func(string) { cancel(&InterruptError{Signal: syscall.SIGTERM}) }
			want := 0
			if refuse {
				want = exitStagerError
			}
			if code := f.s.Run(ctx); code != want {
				t.Fatalf("run = %d, want %d: %s", code, want, f.out)
			}
		})
	}
}

// Uploads that fail or hang after an interruption end within the upload window
// and never turn into a success.
func TestInterruptedUploadFailure(t *testing.T) {
	const script = `trap 'exit 0' TERM; touch ready; while :; do sleep 0.02; done`
	t.Run("refused", func(t *testing.T) {
		f := newFixture(t, sh(script))
		f.store.expired["steps/0.json"] = true
		f.store.expired["out.tar.zst"] = true
		if code := f.runInterrupted(t); code == 0 {
			t.Fatal("success reported without a status")
		}
	})
	t.Run("hanging", func(t *testing.T) {
		f := newFixture(t, sh(script))
		f.s.UploadGrace = 200 * time.Millisecond
		release := make(chan struct{})
		t.Cleanup(func() { close(release) }) // before the server's own cleanup
		f.store.onUpload = func(string) { <-release }
		start := time.Now()
		if code := f.runInterrupted(t); code == 0 {
			t.Fatal("success reported without a status")
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("uploads took %s, want about 200ms", d)
		}
		if !strings.Contains(f.out.String(), "upload window has passed") {
			t.Fatalf("log does not say why: %s", f.out)
		}
	})
}
