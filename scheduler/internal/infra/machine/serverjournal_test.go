package machine_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
)

const (
	jSince = "2030-05-04 10:00:00"
	jUntil = "2030-05-04 10:00:09"
)

func jdest(home string) string {
	return filepath.Join(home, "results", "job1", domain.ServerJournalFile)
}

func readLog(home, name string) string {
	b, _ := os.ReadFile(filepath.Join(home, name))
	return string(b)
}

func captureErr(t *testing.T, err error, code string) {
	t.Helper()
	var ce *domain.CaptureError
	if !errors.As(err, &ce) || ce.Code != code {
		t.Errorf("error %v, want capture error %q", err, code)
	}
}

// Both forms run the same command: journalctl for the unit and the window, through zstd,
// into a temporary file that is renamed. Only a size comes back.
func TestServerJournalCaptureBothForms(t *testing.T) {
	each(t, func(t *testing.T, m domain.Machine, home string) {
		ctx := context.Background()
		const text = "2030-05-04T10:00:01.000000+02:00 host gufo[1]: event=configured PRIVATE\n"
		_ = os.WriteFile(filepath.Join(home, "journal.txt"), []byte(text), 0o600)
		dest := jdest(home)
		res, err := m.ServerJournal(ctx, "gufo.service", jSince, jUntil, dest, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if res.Bytes != int64(len(text)) || res.Truncated {
			t.Errorf("result %+v", res)
		}
		if b, _ := os.ReadFile(dest); string(b) != text { // the zstd stand-in passes the input through
			t.Errorf("file: %q", b)
		}
		if _, err := os.Stat(dest + ".tmp"); err == nil {
			t.Error("the temporary file is left")
		}
		want := "--user -u gufo.service --since " + jSince + " --until " + jUntil + " -o short-iso-precise --no-pager\n"
		if got := readLog(home, "journalctl.log"); got != want {
			t.Errorf("journalctl got %q, want %q", got, want)
		}
		if got := readLog(home, "zstd.log"); got != "-q -T1 -12 -c\n" {
			t.Errorf("zstd got %q", got)
		}

		// the output is cut at the cap; one byte more than the size fits exactly
		res, err = m.ServerJournal(ctx, "gufo.service", jSince, jUntil, dest, 10)
		if err != nil || res.Bytes != 10 || !res.Truncated {
			t.Errorf("cut: %+v %v", res, err)
		}
		if b, _ := os.ReadFile(dest); string(b) != text[:10] {
			t.Errorf("cut file: %q", b)
		}
		res, err = m.ServerJournal(ctx, "gufo.service", jSince, jUntil, dest, int64(len(text)))
		if err != nil || res.Truncated || res.Bytes != int64(len(text)) {
			t.Errorf("exact fit: %+v %v", res, err)
		}

		// an empty window is an empty file
		_ = os.WriteFile(filepath.Join(home, "journal.txt"), nil, 0o600)
		res, err = m.ServerJournal(ctx, "gufo.service", jSince, jUntil, dest, 1<<20)
		if err != nil || res.Bytes != 0 || res.Truncated {
			t.Errorf("empty: %+v %v", res, err)
		}
	})
}

// Nothing from outside the daemon's own values reaches the command: a bad unit, time or
// path is refused before any command runs.
func TestServerJournalRefusesUncheckedValues(t *testing.T) {
	each(t, func(t *testing.T, m domain.Machine, home string) {
		ctx := context.Background()
		ok := jdest(home)
		for name, c := range map[string]struct {
			unit, since, until, dest string
			limit                    int64
		}{
			"unit with a command":   {"gufo.service; id", jSince, jUntil, ok, 100},
			"unit without service":  {"gufo", jSince, jUntil, ok, 100},
			"unit with a quote":     {"gufo'.service", jSince, jUntil, ok, 100},
			"since is text":         {"gufo.service", "yesterday", jUntil, ok, 100},
			"since with a quote":    {"gufo.service", "2030-05-04 10:00:00'; id; '", jUntil, ok, 100},
			"until with a newline":  {"gufo.service", jSince, jUntil + "\nid", ok, 100},
			"relative path":         {"gufo.service", jSince, jUntil, "results/x.zst", 100},
			"path with dot dot":     {"gufo.service", jSince, jUntil, home + "/../x.zst", 100},
			"path with a space":     {"gufo.service", jSince, jUntil, home + "/a b.zst", 100},
			"path with a quote":     {"gufo.service", jSince, jUntil, home + "/a'b.zst", 100},
			"path with a dollar":    {"gufo.service", jSince, jUntil, home + "/$HOME.zst", 100},
			"path not a zst file":   {"gufo.service", jSince, jUntil, home + "/x.log", 100},
			"zero cap":              {"gufo.service", jSince, jUntil, ok, 0},
			"cap above the maximum": {"gufo.service", jSince, jUntil, ok, 4097 << 20},
		} {
			_, err := m.ServerJournal(ctx, c.unit, c.since, c.until, c.dest, c.limit)
			t.Run(name, func(t *testing.T) { captureErr(t, err, "bad_request") })
		}
		if _, err := os.Stat(filepath.Join(home, "journalctl.log")); err == nil {
			t.Error("a command ran for a refused request")
		}
	})
}

func TestZoneIsAnOffset(t *testing.T) {
	each(t, func(t *testing.T, m domain.Machine, home string) {
		z, err := m.Zone(context.Background())
		if err != nil || len(z) != 6 || (z[0] != '+' && z[0] != '-') || z[3] != ':' {
			t.Errorf("zone %q %v", z, err)
		}
	})
}

// toolDir returns a directory to use as PATH: links to the plain tools the command needs, and
// the given scripts as journalctl and zstd (nil: absent).
func toolDir(t *testing.T, journalctl, zstd *string) string {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"mkdir", "head", "stat", "truncate", "mv", "rm", "cat", "date", "tr", "dirname", "bash", "env"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s is not installed", tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, script := range map[string]*string{"journalctl": journalctl, "zstd": zstd} {
		if script != nil {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/usr/bin/env bash\n"+*script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func localWith(t *testing.T, path string) (domain.Machine, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	m, err := machine.NewLocal(machine.ShellConfig{Unit: "u/gufo.container", Backup: "b/gufo.container", Service: "gufo.service", Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path) // after bash is found
	return m, home
}

// Each way the capture fails has a short code, and no partial file is left behind.
func TestServerJournalFailureCodes(t *testing.T) {
	ok, fail, drain := "cat /dev/null", "exit 1", "cat >/dev/null; exit 1"
	pass := "cat"
	cases := []struct {
		name          string
		journalctl    *string
		zstd          *string
		code          string
		noDestination bool
	}{
		{"zstd is not installed", &ok, nil, "zstd_missing", false},
		{"journalctl is not installed", nil, &pass, "journal_failed", false},
		{"journalctl fails", &fail, &pass, "journal_failed", false},
		{"zstd fails", &ok, &drain, "zstd_failed", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, home := localWith(t, toolDir(t, c.journalctl, c.zstd))
			dest := jdest(home)
			_, err := m.ServerJournal(context.Background(), "gufo.service", jSince, jUntil, dest, 1<<20)
			captureErr(t, err, c.code)
			for _, f := range []string{dest, dest + ".tmp"} {
				if _, err := os.Stat(f); err == nil {
					t.Errorf("%s exists after the failure", f)
				}
			}
		})
	}
	t.Run("the directory cannot be made", func(t *testing.T) {
		m, home := localWith(t, toolDir(t, &ok, &pass))
		_ = os.WriteFile(filepath.Join(home, "results"), []byte("a file"), 0o600) // a file where the directory should be
		_, err := m.ServerJournal(context.Background(), "gufo.service", jSince, jUntil, jdest(home), 1<<20)
		captureErr(t, err, "write_failed")
	})
}

// The fake machine takes the lines of its journal.log inside the window; the cap and a
// forced failure work as on the real machine.
func TestFakeServerJournal(t *testing.T) {
	root := t.TempDir()
	fake, err := machine.NewFake(root)
	if err != nil {
		t.Fatal(err)
	}
	log := "2030-05-04 09:59:59 before\n2030-05-04 10:00:00 first\n2030-05-04 10:00:08 last\n2030-05-04 10:00:09 after\n"
	_ = os.WriteFile(filepath.Join(root, "journal.log"), []byte(log), 0o600)
	dest := filepath.Join(t.TempDir(), "r", domain.ServerJournalFile)
	var port domain.ServerJournaler = fake
	res, err := port.ServerJournal(context.Background(), "gufo.service", jSince, jUntil, dest, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "2030-05-04 10:00:00 first\n2030-05-04 10:00:08 last\n" || res.Bytes != int64(len(b)) {
		t.Errorf("file %q result %+v", b, res)
	}
	if res, err := port.ServerJournal(context.Background(), "gufo.service", jSince, jUntil, dest, 5); err != nil || !res.Truncated || res.Bytes != 5 {
		t.Errorf("cut: %+v %v", res, err)
	}
	_ = os.WriteFile(filepath.Join(root, "fail_server_journal"), []byte("zstd_missing\n"), 0o600)
	_, err = port.ServerJournal(context.Background(), "gufo.service", jSince, jUntil, dest, 1<<20)
	captureErr(t, err, "zstd_missing")
	if z, err := port.Zone(context.Background()); err != nil || len(z) != 6 {
		t.Errorf("zone %q %v", z, err)
	}
}
