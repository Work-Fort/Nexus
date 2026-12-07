package machine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func writeProbe(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func localShell(t *testing.T) *Shell {
	t.Helper()
	m, err := NewLocal(ShellConfig{Unit: "unit.service", Backup: "backup.service", Service: "nexus-model.service", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEnergyProbeReadsTheProgramsJSONLine(t *testing.T) {
	sh := localShell(t)
	probe := EnergyProbe{Cmd: sh, Argv: []string{writeProbe(t, `echo '{"energy_uj": 42000000, "energy_range_uj": 262143328850, "extra": true}'`)}, Timeout: 5 * time.Second}
	r, err := probe.Read(context.Background())
	if err != nil || r.EnergyUJ != 42000000 || r.RangeUJ != 262143328850 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestEnergyProbeFailures(t *testing.T) {
	sh := localShell(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		body, want string
		timeout    time.Duration
	}{
		"exit status": {`echo '{"energy_uj": 1, "energy_range_uj": 2}'; exit 3`, "status 3", 5 * time.Second},
		"not json":    {`echo hello`, "not a JSON line", 5 * time.Second},
		"no range":    {`echo '{"energy_uj": 1}'`, "not a JSON line", 5 * time.Second},
		"hangs":       {`sleep 30`, "timeout", 300 * time.Millisecond},
	} {
		_, err := EnergyProbe{Cmd: sh, Argv: []string{writeProbe(t, tc.body)}, Timeout: tc.timeout}.Read(ctx)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := (EnergyProbe{Cmd: sh, Argv: []string{"/nonexistent/probe"}, Timeout: time.Second}).Read(ctx); err == nil {
		t.Error("a program that does not exist was read")
	}
	// the output is cut: a probe that prints a lot is not read whole
	big := writeProbe(t, `head -c 100000 /dev/zero | tr '\0' 'x'`)
	out, _, err := sh.Output(ctx, []string{big}, 5*time.Second, 100)
	if err != nil || len(out) != 100 {
		t.Errorf("cut output: %d bytes, %v", len(out), err)
	}
}

func TestFakeMachineAnswersTheProbeFromAFile(t *testing.T) {
	dir := t.TempDir()
	f, err := NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	probe := EnergyProbe{Cmd: f, Argv: []string{"/probe"}, Timeout: time.Second}
	if _, err := probe.Read(context.Background()); err == nil {
		t.Error("no file: the program is not found")
	}
	if err := os.WriteFile(filepath.Join(dir, "energy"), []byte(`{"energy_uj": 7, "energy_range_uj": 9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := probe.Read(context.Background()); err != nil || r != (domain.EnergyReading{EnergyUJ: 7, RangeUJ: 9}) {
		t.Errorf("%+v %v", r, err)
	}
}
