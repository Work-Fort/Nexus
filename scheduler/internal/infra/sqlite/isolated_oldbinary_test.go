package sqlite

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/storetest"
)

// oldBinaryCommit is the last release before isolated placement (migration 013).
const oldBinaryCommit = "a3b5b22b"

// skipOrFail skips when the old commit cannot be built locally, but fails in CI (CI set) or when
// NEXUS_REQUIRE_OLD_BINARY=1, so the downgrade proof is never silently skipped where it must run.
func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" || os.Getenv("NEXUS_REQUIRE_OLD_BINARY") == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// buildOldDriver exports oldBinaryCommit with git archive, drops the driver into that tree and
// compiles it, so the downgrade runs that commit's real sqlite store and migrations.
func buildOldDriver(t *testing.T) string {
	t.Helper()
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		skipOrFail(t, "not in a git checkout: %v", err)
	}
	repo := strings.TrimSpace(string(root))
	if err := exec.Command("git", "-C", repo, "cat-file", "-e", oldBinaryCommit+"^{commit}").Run(); err != nil {
		skipOrFail(t, "commit %s not available (shallow checkout?): %v", oldBinaryCommit, err)
	}
	src := filepath.Join(t.TempDir(), "old")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	archive := exec.Command("git", "-C", repo, "archive", "--format=tar", oldBinaryCommit)
	untar := exec.Command("tar", "-x", "-C", src)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	untar.Stdin = pipe
	if err := untar.Start(); err != nil {
		t.Fatal(err)
	}
	if err := archive.Run(); err != nil {
		t.Fatalf("git archive %s: %v", oldBinaryCommit, err)
	}
	if err := untar.Wait(); err != nil {
		t.Fatalf("untar: %v", err)
	}
	driver, err := os.ReadFile(filepath.Join("testdata", "olddriver", "main.go.txt"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(src, "scheduler", "cmd", "olddowngrade")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), driver, 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "olddowngrade")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "./scheduler/cmd/olddowngrade")
	build.Dir = src
	build.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the %s driver: %v\n%s", oldBinaryCommit, err, out)
	}
	return bin
}

func runOld(t *testing.T, bin string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("old binary %v: %v\n%s", args[1:], err, out.String())
	}
	if !strings.Contains(out.String(), "OK") {
		t.Fatalf("old binary %v: %s", args[1:], out.String())
	}
}

// Matrix 8: the real a3b5b22b code opens a database holding head and member isolated jobs in
// every state and sees none of them (list, get, state, cancel, move, requeue counts, pending
// queue, placed list). Then it creates an ordinary job colliding with an isolated id; the
// upgraded store fails closed (ambiguous) on lookup and control of that id.
func TestIsolatedDowngradeOldBinary(t *testing.T) {
	bin := buildOldDriver(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nexus.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, st := range []string{"pending", "running", "failed", "cancelled", "done"} {
		hj := "job" + st
		id := domain.IsolatedMemberJobID("head", hj, 1, 1)
		raw := []byte(`{"id":"` + id + `","isolation":{"profile":1}}`)
		b := domain.IsolatedBinding{Head: "head", HeadJob: hj, HeadGeneration: 1, Member: "m", MemberJobID: id, Attempt: 1,
			JobDigest: domain.JobDigest(raw), Isolation: domain.IsolationReq{Profile: 1}}
		if _, err := s.AdmitIsolated(ctx, b, raw, false, nil); err != nil {
			t.Fatal(err)
		}
		if st == "running" || st == "done" {
			storetest.Claim(t, s, id)
		}
		if st == "done" {
			storetest.RecordPassed(t, s, id)
		}
		if st != "pending" && st != "running" {
			if err := s.FinishIsolated(ctx, id, st, "", false, domain.CleanupVerified); err != nil {
				t.Fatal(err)
			}
		}
		hd := "hd" + string(rune('a'+i))
		if err := s.CreateIsolatedHeadJob(ctx, hd, raw, b.Isolation, domain.IsolatedHeadIntent{HeadJob: hj, HeadGeneration: 1, Version: 1}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id, hd)
	}
	_ = s.Close()

	runOld(t, bin, append([]string{path, "check"}, ids...)...)

	collide := ids[0] // a pending member isolated job
	runOld(t, bin, path, "collide", collide)

	s, err = Open(path)
	if err != nil {
		t.Fatalf("upgraded binary reopens after downgrade: %v", err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.GetJob(ctx, collide); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("get of a colliding id: %v, want ambiguous", err)
	}
	if _, err := s.IsolatedJobState(ctx, collide); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("isolated lookup of a colliding id: %v, want ambiguous", err)
	}
	if err := s.RequestCancel(ctx, collide); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("cancel of a colliding id: %v, want ambiguous", err)
	}
	if err := s.SetPriority(ctx, collide, 3); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("move of a colliding id: %v, want ambiguous", err)
	}
	if _, err := s.CountAttempts(ctx, collide); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("requeue (count attempts) of a colliding id: %v, want ambiguous", err)
	}
	if _, err := s.LatestAttempt(ctx, collide); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("requeue (latest attempt) of a colliding id: %v, want ambiguous", err)
	}
	// the legacy row must not have been touched by any of the refused calls
	var cancelReq, prio int
	if err := s.DB().QueryRowContext(ctx, "SELECT cancel_requested, priority FROM jobs WHERE id = ?", collide).Scan(&cancelReq, &prio); err != nil {
		t.Fatal(err)
	}
	if cancelReq != 0 || prio != 0 {
		t.Errorf("a refused call mutated the colliding legacy row: cancel_requested=%d priority=%d", cancelReq, prio)
	}
}
