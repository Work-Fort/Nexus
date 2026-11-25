package machine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stubBin puts stand-ins for systemctl, journalctl and podman first on PATH.
func stubBin(t *testing.T, systemctl, journalctl, podman string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"systemctl": systemctl, "journalctl": journalctl, "podman": podman} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func engineLogShell(t *testing.T) *Shell {
	t.Helper()
	m, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The script asks the journal of the unit's present run, tail-capped, and falls back to the
// container's log when the journal has nothing.
func TestEngineLogScript(t *testing.T) {
	s := engineLogScript("nexus-e.service", "eng-j1", 50, 4096)
	for _, frag := range []string{
		`u='nexus-e.service'`,
		`journalctl --user -u "$u" "_SYSTEMD_INVOCATION_ID=$id" -n 50 --no-pager -o short-iso`,
		`tail -c 4096`,
		`podman logs --tail 50 'eng-j1' 2>&1`,
	} {
		if !strings.Contains(s, frag) {
			t.Errorf("the script lacks %q:\n%s", frag, s)
		}
	}
	if strings.Contains(engineLogScript("u.service", "", 5, 10), "podman") {
		t.Error("podman without a container")
	}
}

func TestEngineLogReadsTheJournalThenTheContainer(t *testing.T) {
	m := engineLogShell(t)
	stubBin(t, `echo inv123`, `echo "journal $*" | tr ' ' '_'`, `echo "container $*"`)
	out, err := m.EngineLog(context.Background(), "nexus-e.service", "eng-j1", 7, 1000)
	if err != nil || !strings.Contains(string(out), "_SYSTEMD_INVOCATION_ID=inv123") || !strings.Contains(string(out), "-n_7_") || strings.Contains(string(out), "container") {
		t.Errorf("journal: %q %v", out, err)
	}
	stubBin(t, `echo inv123`, `exit 0`, `echo "container $*"`)
	out, err = m.EngineLog(context.Background(), "nexus-e.service", "eng-j1", 7, 1000)
	if err != nil || !strings.Contains(string(out), "container logs --tail 7 eng-j1") {
		t.Errorf("fallback: %q %v", out, err)
	}
	stubBin(t, `exit 0`, `echo x; seq 1 5000`, `exit 1`)
	out, err = m.EngineLog(context.Background(), "nexus-e.service", "", 7, 100)
	if err != nil || len(out) > 101 {
		t.Errorf("the byte cap: %d bytes %v", len(out), err)
	}
}

func TestEngineLogRefusesBadArguments(t *testing.T) {
	m := engineLogShell(t)
	for _, c := range []struct {
		unit, container string
		tail            int
		max             int64
	}{{"bad unit;x", "", 5, 10}, {"u.service", "a b", 5, 10}, {"u.service", "", 0, 10}, {"u.service", "", 5, 0}, {"u.service", "", 200000, 10}} {
		if _, err := m.EngineLog(context.Background(), c.unit, c.container, c.tail, c.max); err == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
}
