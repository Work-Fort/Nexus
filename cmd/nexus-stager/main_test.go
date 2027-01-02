// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
)

// runAsStager makes the test binary behave as nexus-stager, so the tests send
// real signals to a real process.
const runAsStager = "NEXUS_STAGER_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runAsStager) != "" {
		os.Exit(run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// signalStager runs "nexus-stager run" with one step, sends it sig once the
// step has created the file "ready", and returns the exit code, the step's
// status and the uploaded objects.
func signalStager(t *testing.T, sig syscall.Signal, script string, stopGraceS int64) (int, cloudstage.StepStatus, map[string][]byte) {
	t.Helper()
	var mu sync.Mutex
	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		objects[strings.TrimPrefix(r.URL.Path, "/")] = b
	}))
	defer srv.Close()
	put := func(key string) cloudstage.Upload {
		return cloudstage.Upload{Method: cloudstage.UploadPUT, URL: srv.URL + "/" + key}
	}
	raw, err := cloudstage.EncodeManifest(&cloudstage.Manifest{
		Version: cloudstage.ManifestVersion, Job: "job1", TaskName: "nexus-job1", Nonce: "0123456789abcdef",
		StartDeadline: time.Now().Add(time.Hour),
		Source:        cloudstage.Source{URL: srv.URL + "/src", SHA256: strings.Repeat("0", 64)},
		Steps: []cloudstage.Step{{
			Name: "work", Argv: []string{"/bin/sh", "-c", script}, TimeoutS: 60, StopGraceS: stopGraceS, StatusUpload: put("status"),
		}},
		Artifacts: cloudstage.Artifacts{Globs: []string{"*.out"}, Upload: put("out"), IndexUpload: put("index")},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, d := range []string{cloudstage.WorkDir, cloudstage.ArtifactsDir} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, cloudstage.ManifestFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "run")
	cmd.Env = append(os.Environ(), runAsStager+"=1", "NEXUS_STAGE_ROOT="+root)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	hung := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	defer hung.Stop()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(root, cloudstage.WorkDir, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("the step did not get ready: %s", log.String())
		}
	}
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	mu.Lock()
	defer mu.Unlock()
	var st cloudstage.StepStatus
	if err := json.Unmarshal(objects["status"], &st); err != nil {
		t.Fatalf("status %q: %v; log: %s", objects["status"], err, log.String())
	}
	return cmd.ProcessState.ExitCode(), st, objects
}

func TestSignalLetsTheStepSaveItsWork(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			// The step only ever gets SIGTERM, whatever the stager received.
			code, st, objects := signalStager(t, sig,
				`trap 'echo saved > ckpt.out; exit 0' TERM; touch ready; while :; do sleep 0.02; done`, 0)
			want := map[syscall.Signal]string{syscall.SIGTERM: "SIGTERM", syscall.SIGINT: "SIGINT"}[sig]
			if code != 143 || !st.Interrupted || st.Signal != want || st.ExitCode != 143 || st.OOMHint || st.TimedOut {
				t.Fatalf("exit %d, status %+v", code, st)
			}
			dir := t.TempDir()
			if _, err := cloudstage.UnpackTarZst(bytes.NewReader(objects["out"]), dir, cloudstage.UnpackLimits{MaxTotalBytes: 1 << 20}); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "workspace", "ckpt.out")); string(b) != "saved\n" {
				t.Fatalf("checkpoint = %q", b)
			}
			if len(objects["index"]) == 0 {
				t.Fatal("output index not uploaded")
			}
		})
	}
}

func TestSignalKillsAStepThatIgnoresIt(t *testing.T) {
	code, st, objects := signalStager(t, syscall.SIGTERM,
		`trap '' TERM; touch ready; while :; do sleep 0.02; done`, 1)
	if code != 137 || !st.Interrupted || st.ExitCode != 137 || st.OOMHint {
		t.Fatalf("exit %d, status %+v", code, st)
	}
	if len(objects["out"]) == 0 {
		t.Fatal("outputs not uploaded")
	}
}

func TestRunArgs(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d", code)
	}
	if code := run([]string{"bogus"}); code != 2 {
		t.Fatalf("run(bogus) = %d", code)
	}
}
