// Package gitfetch fetches one commit of a repository into a build's workspace with git. Every
// git command is an argument list (never a shell), the URL and the ref come after "--", and
// git may use only the transports the request allows.
package gitfetch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Git is the fetcher. Exe is the git program (default "git" on PATH); Timeout bounds each
// command (default 30 minutes).
type Git struct {
	Exe     string
	Timeout time.Duration
}

var _ domain.SourceFetcher = Git{}

// Fetch makes Dir a git repository when it is not one, fetches Ref from URL (depth 1, no
// tags), checks out what was fetched (tracked files are reset; untracked build output stays
// for an incremental build) and returns the commit.
func (g Git) Fetch(ctx context.Context, r domain.FetchRequest) (string, error) {
	if r.Dir == "" || r.URL == "" || r.Ref == "" {
		return "", errors.New("fetch: a directory, a URL and a ref are needed")
	}
	if !r.AllowLocal && !domain.ValidJobRepoURL(r.URL) {
		return "", errors.New("fetch: the URL is not an https or ssh URL")
	}
	exe := g.Exe
	if exe == "" {
		exe = "git"
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	var log *os.File
	if r.LogPath != "" {
		if err := os.MkdirAll(filepath.Dir(r.LogPath), 0o700); err != nil {
			return "", err
		}
		f, err := os.OpenFile(r.LogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		log = f
	}
	// The transports git may use: https and ssh, and a local path only for a URL the
	// operator wrote. ext:: and the other remote helpers are never allowed.
	protos := []string{"-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always"}
	if r.AllowLocal {
		protos = append(protos, "-c", "protocol.file.allow=always")
	}
	// No automatic maintenance: "git fetch" otherwise starts "git maintenance run --auto
	// --detach" (or "gc --auto" in older git), which outlives the fetch and writes under .git
	// (a lock file, packs) while the build goes on, is paused or has its workspace removed.
	// A removal racing it fails, and a build's workspace is short-lived anyway.
	quiet := []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}
	run := func(args ...string) (string, error) {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(c, exe, append(quiet[:len(quiet):len(quiet)], args...)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/bin/false", "LC_ALL=C")
		var out strings.Builder
		cmd.Stdout = &out
		if log != nil {
			_, _ = fmt.Fprintf(log, "$ git %s\n", strings.Join(args, " "))
			cmd.Stderr = log
		}
		err := cmd.Run()
		if log != nil && out.Len() > 0 {
			_, _ = log.WriteString(out.String())
		}
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out.String()), nil
	}
	if st, err := os.Stat(filepath.Join(r.Dir, ".git")); err != nil || !st.IsDir() {
		if err := os.MkdirAll(r.Dir, 0o700); err != nil {
			return "", err
		}
		if _, err := run("init", "-q", r.Dir); err != nil {
			return "", fmt.Errorf("git init: %w", err)
		}
	}
	args := append([]string{"-C", r.Dir}, protos...)
	args = append(args, "fetch", "-q", "--depth", "1", "--no-tags", "--no-recurse-submodules", "--", r.URL, r.Ref)
	if _, err := run(args...); err != nil {
		return "", fmt.Errorf("git fetch: %w", err)
	}
	if _, err := run("-C", r.Dir, "-c", "advice.detachedHead=false", "checkout", "-q", "--force", "--detach", "FETCH_HEAD"); err != nil {
		return "", fmt.Errorf("git checkout: %w", err)
	}
	commit, err := run("-C", r.Dir, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git rev-parse: %w", err)
	}
	if !domain.ValidCommit(commit) {
		return "", fmt.Errorf("git rev-parse: not a commit id")
	}
	if domain.ValidCommit(r.Ref) && commit != r.Ref {
		return "", fmt.Errorf("fetch: checked out %s, not the commit asked for", commit)
	}
	return commit, nil
}
