package gitfetch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// A commit and a branch are fetched into a new workspace and into one that holds an earlier
// checkout and build output: tracked files follow the commit, untracked output stays.
func TestFetch(t *testing.T) {
	repo, commits := testkit.GitRepo(t)
	dir := filepath.Join(t.TempDir(), "ws")
	log := filepath.Join(t.TempDir(), "fetch.log")
	g := Git{}
	got, err := g.Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: repo, Ref: commits[0], AllowLocal: true, LogPath: log})
	if err != nil {
		b, _ := os.ReadFile(log)
		t.Fatalf("%v\n%s", err, b)
	}
	if got != commits[0] {
		t.Fatalf("commit %s, want %s", got, commits[0])
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "src", "main.txt")); string(b) != "one\n" {
		t.Errorf("checkout: %q", b)
	}
	_ = os.MkdirAll(filepath.Join(dir, "target"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "target", "out"), []byte("o"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "README"), []byte("changed"), 0o600)
	got, err = g.Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: repo, Ref: "main", AllowLocal: true, LogPath: log})
	if err != nil || got != commits[1] {
		t.Fatalf("main: %s %v", got, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "README")); string(b) != "demo two\n" {
		t.Errorf("a tracked file was not reset: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "target", "out")); err != nil {
		t.Error("the untracked build output is gone")
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "$ git -C") {
		t.Errorf("the log does not show the commands: %s", b)
	}
}

// A local path is refused for a URL a job gave (only https and ssh), even when git would
// fetch it; a commit that is not in the repository and an unknown ref fail.
func TestFetchRefusals(t *testing.T) {
	repo, _ := testkit.GitRepo(t)
	g := Git{}
	dir := filepath.Join(t.TempDir(), "ws")
	if _, err := g.Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: repo, Ref: "main"}); err == nil {
		t.Error("a local path was fetched for a job's URL")
	}
	if _, err := g.Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: "file://" + repo, Ref: "main"}); err == nil {
		t.Error("file:// was fetched for a job's URL")
	}
	if _, err := g.Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: repo, Ref: strings.Repeat("ab", 20), AllowLocal: true}); err == nil {
		t.Error("a commit that is not in the repository was fetched")
	}
	if _, err := g.Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: repo, Ref: "nope", AllowLocal: true}); err == nil {
		t.Error("an unknown ref was fetched")
	}
	// an https URL that cannot be reached fails quickly with the transport allowed (the
	// address is a reserved documentation one; an already-cancelled context means no wait)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Fetch(ctx, domain.FetchRequest{Dir: dir, URL: "https://192.0.2.1/team/a.git", Ref: "main"}); err == nil {
		t.Error("a cancelled fetch succeeded")
	}
}

// A fetch leaves no git process behind: git's automatic maintenance (or "gc --auto" in older
// git) detaches from the fetch and goes on writing under .git after Fetch has returned, so a
// workspace removed right after a build was paused at the end of its fetch (a cluster job's
// eviction) could fail on a lock file it creates. Fetch turns it off.
func TestFetchStartsNoBackgroundMaintenance(t *testing.T) {
	repo, _ := testkit.GitRepo(t)
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("GIT_TRACE", trace)
	dir := filepath.Join(t.TempDir(), "ws")
	if _, err := (Git{}).Fetch(context.Background(), domain.FetchRequest{Dir: dir, URL: repo, Ref: "main", AllowLocal: true}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "run_command:") && (strings.Contains(line, "maintenance") || strings.Contains(line, "gc --auto")) {
			t.Errorf("the fetch started background maintenance: %s", line)
		}
	}
}
