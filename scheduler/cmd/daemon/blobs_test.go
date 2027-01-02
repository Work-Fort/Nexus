// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// TestDaemonKeepsBlobsInTheDatabase: with blobs.backend database the files of an ended job and
// the bundles are in the SQLite file alone, and are served from there, also after the backend
// is changed back.
func TestDaemonKeepsBlobsInTheDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))
	dbPath, root := filepath.Join(dir, "state", "nexus.db"), filepath.Join(dir, "results")
	jobDir := filepath.Join(root, "ended-job")
	for _, d := range []string{filepath.Dir(dbPath), filepath.Join(dir, "fake"), jobDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour).UTC()
	logFile := filepath.Join(jobDir, "01-step.log")
	if err := errors.Join(os.WriteFile(logFile, []byte("kept line\n"), 0o600), os.Chtimes(logFile, old, old)); err != nil {
		t.Fatal(err)
	}
	s, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	job := &domain.Job{ID: "ended-job", Owner: "o", StartedAt: &old, FinishedAt: &old,
		Run: domain.RunRecord{Results: jobDir, Steps: []domain.StepResult{{Name: "01-step", Log: logFile, Outcome: domain.OutcomeOK}}}}
	err = errors.Join(s.CreateJob(t.Context(), job), s.UpdateJob(t.Context(), job))
	_, serr := s.DB().Exec("UPDATE jobs SET state = ? WHERE id = ?", int(domain.JobDone), job.ID) // a new job is always pending
	if err := errors.Join(err, serr, s.Close()); err != nil {
		t.Fatal(err)
	}

	run := func(backend string, check func(url string)) {
		t.Helper()
		addr := heldTCPAddr(t)
		cfgPath := filepath.Join(dir, "config.yaml")
		body := fmt.Sprintf("scheduler:\n  listen: [%q]\n  db: %q\n  results_root: %q\n  log_level: error\n  outputs: {serve: true}\n  blobs: {backend: %s}\n  machine: {name: node-a, kind: fake, fake_root: %q}\n  baseline: {manage: false}\n  runner: {step_launch: child}\n",
			addr, dbPath, root, backend, filepath.Join(dir, "fake"))
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- Run(ctx, cfg, "test") }()
		waitCtx, waitCancel := testWaitContext(t, ctx)
		defer waitCancel()
		var health struct{ Status string }
		if err := waitForJSON(waitCtx, &http.Client{Timeout: 2 * time.Second}, "http://"+addr+"/v1/health", done, &health); err != nil {
			t.Fatal(err)
		}
		check("http://" + addr)
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}
	request := func(method, url, body string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode/100 != 2 {
			t.Fatalf("%s %s: %s %s %v", method, url, res.Status, b, err)
		}
		return string(b)
	}
	wantLog := func(url string) {
		t.Helper()
		if got := request(http.MethodGet, url+"/v1/jobs/ended-job/steps/01-step/log", ""); !strings.Contains(got, "kept line") {
			t.Errorf("log %q", got)
		}
	}

	run("database", func(url string) {
		for until := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			wantLog(url) // at every moment of the move
			if _, err := os.Lstat(jobDir); errors.Is(err, os.ErrNotExist) {
				break
			}
			if time.Now().After(until) {
				t.Fatal("the ended job's files were not moved")
			}
		}
		wantLog(url)
		request(http.MethodPut, url+"/v1/bundles/tools?filename=run.sh", "echo")
		var info domain.BundleInfo
		if err := json.Unmarshal([]byte(request(http.MethodGet, url+"/v1/bundles/tools", "")), &info); err != nil || info.SizeBytes != 4 || info.Path != "" {
			t.Errorf("bundle %+v, %v", info, err)
		}
		if _, err := os.Lstat(filepath.Join(filepath.Dir(dbPath), "bundles")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the bundles directory: %v", err)
		}
	})
	run("filesystem", wantLog)
}
