package machine_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// adapters are the two forms of the shell adapter under test. Both run the real command
// scripts under bash with a scratch HOME and stub systemctl, journalctl and podman: "ssh"
// through a local stand-in for the wrapper script, "local" directly.
//
// "ssh-fish" is the SSH form with fish as the login shell on the far side: nothing may
// assume a POSIX login shell there. It runs where fish is installed.
var adapters = []string{"ssh", "ssh-fish", "local"}

func each(t *testing.T, fn func(t *testing.T, m domain.Machine, home string)) {
	for _, kind := range adapters {
		t.Run(kind, func(t *testing.T) {
			if kind == "ssh-fish" {
				if _, err := exec.LookPath("fish"); err != nil {
					t.Skip("fish is not installed")
				}
			}
			m, home := newShellMachine(t, kind)
			fn(t, m, home)
		})
	}
}

// newShellMachine returns the adapter as the port.
func newShellMachine(t *testing.T, kind string) (domain.Machine, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(filepath.Join(home, ".config/containers/systemd"), 0o700); err != nil {
		t.Fatal(err)
	}
	base, _ := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(home, ".config/containers/systemd/gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := machine.ShellConfig{Wrapper: testkit.Testdata("local-wrapper.sh"), Unit: ".config/containers/systemd/gufo.container",
		Backup: ".local/share/nexus/gufo.container.baseline", Service: "gufo.service", Timeout: 20 * time.Second}
	var m domain.Machine
	var err error
	if kind == "local" {
		t.Setenv("HOME", home)
		t.Setenv("PATH", testkit.Testdata("stubs")+":"+os.Getenv("PATH"))
		m, err = machine.NewLocal(cfg)
	} else {
		if kind == "ssh-fish" {
			cfg.Wrapper = testkit.Testdata("fish-wrapper.sh")
		}
		t.Setenv("NEXUS_FAKE_HOME", home)
		m, err = machine.NewSSH(cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return m, home
}

func TestShellUnitBackupWriteRestore(t *testing.T) { each(t, testShellUnitBackupWriteRestore) }

func testShellUnitBackupWriteRestore(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	base, baseSHA := testkit.Baseline(t)
	if sha, err := m.UnitSHA(ctx); err != nil || sha != baseSHA {
		t.Fatalf("unit sha %q %v", sha, err)
	}
	if sha, err := m.BackupSHA(ctx); err != nil || sha != "" {
		t.Fatalf("backup sha before a backup: %q %v", sha, err)
	}
	if err := m.BackupUnit(ctx); err != nil {
		t.Fatal(err)
	}
	if sha, _ := m.BackupSHA(ctx); sha != baseSHA {
		t.Error("backup differs from the unit")
	}
	if text, err := m.ReadBackup(ctx); err != nil || text != base {
		t.Errorf("ReadBackup is not byte-exact: %v", err)
	}
	if text, err := m.ReadUnit(ctx); err != nil || text != base {
		t.Errorf("ReadUnit is not byte-exact: %v", err)
	}
	spec := domain.ServerSpec{Flags: map[string]domain.FlagEdit{"--cache-ram-bytes": {Value: "17179869184"}},
		Volumes: map[string]string{"~/.local/share/gufo/cache-disk": "/cache"}}
	variant, err := domain.RenderUnit(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.WriteUnit(ctx, variant, domain.VolumeDirs(spec)); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(home, ".config/containers/systemd/gufo.container")
	if b, _ := os.ReadFile(unitPath); string(b) != variant {
		t.Error("the written unit is not byte-exact")
	}
	if sha, _ := m.UnitSHA(ctx); sha != domain.SHA256Text(variant) {
		t.Error("sha after write")
	}
	if st, err := os.Stat(filepath.Join(home, ".local/share/gufo/cache-disk")); err != nil || !st.IsDir() {
		t.Error("the volume directory was not created")
	}
	if entries, _ := os.ReadDir(filepath.Dir(unitPath)); len(entries) != 1 {
		t.Errorf("temporary files left beside the unit: %d entries", len(entries))
	}
	if err := m.RestoreBackup(ctx); err != nil {
		t.Fatal(err)
	}
	if sha, _ := m.UnitSHA(ctx); sha != baseSHA {
		t.Error("restore did not bring the baseline back")
	}
}

func TestShellRefusesUncheckedText(t *testing.T) { each(t, testShellRefusesUncheckedText) }

func testShellRefusesUncheckedText(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	if err := m.WriteUnit(ctx, "x", []string{"x; touch pwned"}); !errors.Is(err, domain.ErrMachine) {
		t.Errorf("volume directory: %v", err)
	}
	if _, err := m.ImageExists(ctx, "x:1.2.3; touch pwned"); !errors.Is(err, domain.ErrMachine) {
		t.Errorf("image reference: %v", err)
	}
	if _, err := m.Journal(ctx, `2026"; touch pwned; "`); !errors.Is(err, domain.ErrMachine) {
		t.Errorf("journal start time: %v", err)
	}
	found := false
	_ = filepath.Walk(home, func(p string, _ os.FileInfo, _ error) error {
		found = found || strings.Contains(p, "pwned")
		return nil
	})
	if _, err := os.Stat("pwned"); err == nil || found {
		t.Error("an injected command ran")
	}
}

func TestShellServiceCommands(t *testing.T) { each(t, testShellServiceCommands) }

func testShellServiceCommands(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	if err := m.RestartService(ctx); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(home, "systemctl.log"))
	want := "--user daemon-reload\n--user stop gufo.service\n--user reset-failed gufo.service\n--user start --no-block gufo.service\n"
	if string(b) != want {
		t.Errorf("systemctl calls:\n%s", b)
	}
	if st, _ := m.ServiceState(ctx); st != "active" {
		t.Errorf("state %q", st)
	}
	_ = os.WriteFile(filepath.Join(home, "service-state"), []byte("failed\n"), 0o600)
	if st, _ := m.ServiceState(ctx); st != "failed" {
		t.Errorf("state %q", st)
	}
	const image = "ghcr.io/gufo-org/toolboxes/gufo-runtime:0.35.0"
	_ = os.WriteFile(filepath.Join(home, "images"), []byte(image+"\n"), 0o600)
	if ok, err := m.ImageExists(ctx, image); err != nil || !ok {
		t.Errorf("image exists: %v %v", ok, err)
	}
	if ok, err := m.ImageExists(ctx, strings.Replace(image, "0.35.0", "0.36.0", 1)); err != nil || ok {
		t.Errorf("missing image: %v %v", ok, err)
	}
	// a locally built image, with the id the store has for it; it is only ever looked up
	const local = "localhost/gufo-runtime:main-0123456789ab"
	id := strings.Repeat("ab", 32)
	_ = os.WriteFile(filepath.Join(home, "images"), []byte(image+"\n"+local+" "+id+"\n"), 0o600)
	if got, err := m.ImageID(ctx, local); err != nil || got != id {
		t.Errorf("image id: %q %v", got, err)
	}
	if got, err := m.ImageID(ctx, image); err != nil || !domain.ValidImageID(got) || got == id {
		t.Errorf("the release image's id: %q %v", got, err)
	}
	if got, err := m.ImageID(ctx, "localhost/gufo-runtime:main-ffffffffffff"); err != nil || got != "" {
		t.Errorf("an absent image: %q %v", got, err)
	}
	if ok, err := m.ImageExists(ctx, local); err != nil || !ok {
		t.Errorf("local image exists: %v %v", ok, err)
	}
	for _, bad := range []string{"localhost/x:tag; reboot", "localhost/x", "x:$(reboot)", ""} {
		if _, err := m.ImageID(ctx, bad); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := m.StopService(ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "systemctl.log")); !strings.Contains(string(b), "--user stop gufo.service\n") {
		t.Errorf("no stop of the service:\n%s", b)
	}
	if mem, err := m.MemAvailableGiB(ctx); err != nil || mem <= 0 {
		t.Errorf("mem %v %v", mem, err)
	}
	if now, err := m.Now(ctx); err != nil || !domain.ValidStamp(now) {
		t.Errorf("now %q %v", now, err)
	}
}

// The SSH adapter counts on the remote side with grep and sed; the fake counts in Go. Both
// must agree, and neither may return log text.
func TestJournalCountsAgreeBetweenAdapters(t *testing.T) {
	each(t, testJournalCountsAgreeBetweenAdapters)
}

func testJournalCountsAgreeBetweenAdapters(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	lines := []string{
		`gufo event=configured capacity_bytes=4294967296 ram_cache=enabled note="an earlier start in the same second"`,
		`gufo event=configured capacity_bytes=17179869184 ram_cache=enabled note="free text"`,
		"gufo event=capture_refused session=3 reason=byte_capacity some PRIVATE text",
		"gufo event=capture_refused session=1 reason=byte_capacity",
		"gufo event=capture_refused reason=too_small",
		"gufo event=snapshot_evicted tokens=5 reason=lru",
		"gufo event=request_done reason=stop",
		"plain line",
	}
	_ = os.WriteFile(filepath.Join(home, "journal.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	got, err := m.Journal(ctx, "2026-11-19 22:00:00")
	if err != nil {
		t.Fatal(err)
	}
	want := domain.JournalCounts{Configured: "event=configured capacity_bytes=17179869184 ram_cache=enabled",
		Counts: map[string]int{"capture_refused:byte_capacity": 2, "capture_refused:too_small": 1, "snapshot_evicted:lru": 1}, ByteCapacity: 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ssh journal:\n got %+v\nwant %+v", got, want)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "journalctl.log")); !strings.Contains(string(b), "--since 2026-11-19 22:00:00") {
		t.Errorf("journalctl was not given the window: %s", b)
	}

	dir := t.TempDir()
	var sb strings.Builder
	sb.WriteString("2026-11-19 21:59:59 gufo event=capture_refused reason=before_the_window\n")
	for _, l := range lines {
		sb.WriteString("2026-11-19 22:00:01 " + l + "\n")
	}
	_ = os.WriteFile(filepath.Join(dir, "journal.log"), []byte(sb.String()), 0o600)
	fake, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	var port domain.MachineProbe = fake
	if fgot, _ := port.Journal(ctx, "2026-11-19 22:00:00"); !reflect.DeepEqual(fgot, want) {
		t.Errorf("fake journal:\n got %+v\nwant %+v", fgot, want)
	}

	_ = os.WriteFile(filepath.Join(home, "journal.txt"), nil, 0o600)
	if empty, err := m.Journal(ctx, "2026-11-19 22:00:00"); err != nil || empty.Configured != "" || len(empty.Counts) != 0 || empty.ByteCapacity != 0 {
		t.Errorf("empty journal: %+v %v", empty, err)
	}
}

// What goes to the far side is one command that every login shell reads the same way.
func TestRemoteCommandIsShellNeutral(t *testing.T) {
	script := "set -u; X='a b'; echo \"$X\" | sed 's/a/\\\\/' ; (exit 7)"
	cmd := machine.RemoteCommand(script)
	if !regexp.MustCompile(`^bash -c 'eval "\$\(echo [A-Za-z0-9+/=]+ \| base64 -d\)"'$`).MatchString(cmd) {
		t.Fatalf("the command is not of the neutral form: %s", cmd)
	}
	for _, sh := range []string{"sh", "bash", "fish", "zsh"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			continue
		}
		out, err := exec.Command(path, "-c", cmd).Output()
		var exit *exec.ExitError
		if string(out) != "\\ b\n" || !errors.As(err, &exit) || exit.ExitCode() != 7 {
			t.Errorf("%s: output %q, error %v; want the script's output and exit status 7", sh, out, err)
		}
	}
}

func TestShellCompanions(t *testing.T) { each(t, testShellCompanions) }

func testShellCompanions(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	const unit = "side-lock.service"
	if active, err := m.CompanionActive(ctx, unit); err != nil || !active {
		t.Fatalf("at first: %v %v", active, err)
	}
	if err := m.StopCompanion(ctx, unit); err != nil {
		t.Fatal(err)
	}
	if active, err := m.CompanionActive(ctx, unit); err != nil || active {
		t.Fatalf("after the stop: %v %v", active, err)
	}
	if err := m.StartCompanion(ctx, unit); err != nil {
		t.Fatal(err)
	}
	if active, err := m.CompanionActive(ctx, unit); err != nil || !active {
		t.Fatalf("after the start: %v %v", active, err)
	}
	b, _ := os.ReadFile(filepath.Join(home, "systemctl.log"))
	for _, want := range []string{"--user stop " + unit, "--user start " + unit, "--user is-active " + unit} {
		if !strings.Contains(string(b), want) {
			t.Errorf("systemctl was not called with %q:\n%s", want, b)
		}
	}
	// a name that is not a unit name never reaches a command
	for _, bad := range []string{"side-lock.service; touch " + filepath.Join(home, "pwned"), "$(reboot).service", "x.timer", ""} {
		if err := m.StopCompanion(ctx, bad); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("%q: %v", bad, err)
		}
		if err := m.StartCompanion(ctx, bad); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("%q: %v", bad, err)
		}
		if _, err := m.CompanionActive(ctx, bad); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "pwned")); err == nil {
		t.Error("text from a unit name was run")
	}
}

func TestShellEngine(t *testing.T) { each(t, testShellEngine) }

func testShellEngine(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	const unit = "nexus-llama-server.service"
	state := filepath.Join(home, "unit-"+unit)
	_ = os.WriteFile(state, []byte("inactive\n"), 0o600)
	if active, err := m.EngineActive(ctx, unit); err != nil || active {
		t.Fatalf("before the start: %v %v", active, err)
	}
	pwned := filepath.Join(home, "pwned")
	argv := []string{"podman", "run", "--rm", "-v", "/path/to/models:/models:ro", "localhost/img:t1",
		"llama-server", "--alias", "a b", "--chat", "it's", "--x=$(touch " + pwned + ")", "semi;touch " + pwned,
		"`touch " + pwned + "`", "two\nlines", "back\\slash \"double\"", "*", "--ctx-size", "131072"}
	if err := m.StartEngine(ctx, domain.EngineRun{Unit: unit, Argv: argv}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(home, "systemd-run.args"))
	if err != nil {
		t.Fatal("systemd-run was not called: ", err)
	}
	got := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	want := append([]string{
		"--user", "--quiet", "--unit=nexus-llama-server", "--slice=nexus.slice", "--collect",
		"--property=TimeoutStopSec=120",
		"--property=UMask=0077",
		"--property=MemorySwapMax=0",
		"--property=OOMScoreAdjust=500",
		"--property=ManagedOOMMemoryPressure=kill",
		"--property=Description=nexus engine", "--",
	}, argv...)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("systemd-run arguments:\n got %q\nwant %q", got, want)
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Error("text from the command line was run")
	}
	if active, err := m.EngineActive(ctx, unit); err != nil || !active {
		t.Fatalf("after the start: %v %v", active, err)
	}
	for state, want := range map[string]bool{"active": true, "activating": true, "deactivating": true, "inactive": false, "failed": false, "": false} {
		_ = os.WriteFile(filepath.Join(home, "unit-"+unit), []byte(state+"\n"), 0o600)
		if active, err := m.EngineActive(ctx, unit); err != nil || active != want {
			t.Errorf("state %q: active=%v %v, want %v", state, active, err, want)
		}
	}
	_ = os.WriteFile(filepath.Join(home, "unit-"+unit), []byte("active\n"), 0o600)
	if err := m.StopEngine(ctx, unit); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "systemctl.log")); !strings.Contains(string(b), "--user stop "+unit+"\n") || !strings.Contains(string(b), "--user reset-failed "+unit+"\n") {
		t.Errorf("systemctl calls:\n%s", b)
	}
	if active, err := m.EngineActive(ctx, unit); err != nil || active {
		t.Errorf("after the stop: %v %v", active, err)
	}
	// names and command lines that are refused before any command runs
	_ = os.Remove(filepath.Join(home, "systemd-run.args"))
	for _, bad := range []string{unit + "; touch " + pwned, "$(reboot).service", "x.timer", ""} {
		if err := m.StartEngine(ctx, domain.EngineRun{Unit: bad, Argv: []string{"true"}}); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("start %q: %v", bad, err)
		}
		if err := m.StopEngine(ctx, bad); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("stop %q: %v", bad, err)
		}
		if _, err := m.EngineActive(ctx, bad); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("active %q: %v", bad, err)
		}
	}
	for _, bad := range [][]string{nil, {}, {"podman", ""}, {"podman", "a\x00b"}} {
		if err := m.StartEngine(ctx, domain.EngineRun{Unit: unit, Argv: bad}); !errors.Is(err, domain.ErrMachine) {
			t.Errorf("argv %q: %v", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "systemd-run.args")); err == nil {
		t.Error("systemd-run was called for a refused start")
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Error("text from a unit name was run")
	}
}

func TestShellEngineContainer(t *testing.T) { each(t, testShellEngineContainer) }

// The unit that starts an engine removes the engine's container when it ends, however it
// ends, and its stop time is stop_timeout_s, not more; the containers are listed with their labels
// and stopped and removed by name, a name that is not one is refused before any shell.
func testShellEngineContainer(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	const unit = "nexus-env-engine.service"
	_ = os.WriteFile(filepath.Join(home, "unit-"+unit), []byte("inactive\n"), 0o600)
	argv := []string{"podman", "run", "--rm", "--name", "nexus-engine-j1", "--label", "nexus.engine=env-engine", "localhost/img:t1"}
	if err := m.StartEngine(ctx, domain.EngineRun{Unit: unit, Argv: argv, Container: "nexus-engine-j1", StopTimeoutS: 30}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(home, "systemd-run.args"))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	want := append([]string{
		"--user", "--quiet", "--unit=nexus-env-engine", "--slice=nexus.slice", "--collect",
		"--property=TimeoutStopSec=30",
		"--property=UMask=0077",
		"--property=MemorySwapMax=0",
		"--property=OOMScoreAdjust=500",
		"--property=ManagedOOMMemoryPressure=kill",
		"--property=ExecStopPost=/usr/bin/env podman rm -f --ignore --time 0 nexus-engine-j1",
		"--property=Description=nexus engine", "--",
	}, argv...)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("systemd-run arguments:\n got %q\nwant %q", got, want)
	}
	if err := m.StartEngine(ctx, domain.EngineRun{Unit: unit, Argv: argv, Container: "bad name; touch x"}); err == nil {
		t.Error("a container name with a command in it was accepted")
	}
	if err := m.StartEngine(ctx, domain.EngineRun{Unit: unit, Argv: argv, Properties: []string{"MemoryMax=64G; touch x"}}); !errors.Is(err, domain.ErrMachine) {
		t.Errorf("bad property accepted: %v", err)
	}

	list := "nexus-engine-j1\tlocalhost/img:t1\trunning\tenv-engine\tj1\nother\talpine\texited\t\t\n"
	if err := os.WriteFile(filepath.Join(home, "containers"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	cs, err := m.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantC := []domain.EngineContainer{{Name: "nexus-engine-j1", Image: "localhost/img:t1", Running: true, Engine: "env-engine", Job: "j1"}, {Name: "other", Image: "alpine"}}
	if !reflect.DeepEqual(cs, wantC) {
		t.Errorf("containers: %+v", cs)
	}
	if args, _ := os.ReadFile(filepath.Join(home, "podman.ps.args")); !strings.Contains(string(args), "nexus.engine") || !strings.Contains(string(args), "nexus.job") {
		t.Errorf("the listing does not ask for the labels: %s", args)
	}
	if err := m.StopContainer(ctx, "nexus-engine-j1", 30); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveContainer(ctx, "nexus-engine-j1"); err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(filepath.Join(home, "podman.log"))
	if string(log) != "stop --ignore -t 30 nexus-engine-j1\nrm -f --ignore nexus-engine-j1\n" {
		t.Errorf("podman calls:\n%s", log)
	}
	for _, bad := range []string{"", "a b", "x;y", "$(id)", "-rf"} {
		if m.StopContainer(ctx, bad, 30) == nil || m.RemoveContainer(ctx, bad) == nil {
			t.Errorf("the container name %q was accepted", bad)
		}
	}
	if m.StopContainer(ctx, "ok", 0) == nil || m.StopContainer(ctx, "ok", 601) == nil {
		t.Error("a stop timeout outside 1 to 600 was accepted")
	}
}

func TestShellCheckDirs(t *testing.T) { each(t, testShellCheckDirs) }

// CheckDirs reads the machine's directories with symbolic links followed: a directory is ok
// when it resolves inside the root, outside when a link leads out of it, missing when it is
// not a directory (a file, or not there), and everything is missing when the root is.
func testShellCheckDirs(t *testing.T, m domain.Machine, home string) {
	ctx := context.Background()
	root := filepath.Join(home, "models")
	outside := filepath.Join(home, "elsewhere")
	for _, d := range []string{"fam/var/tok", "fam/other", outside} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil && !strings.HasPrefix(d, outside) {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "fam", "var"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "afile"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	pwned := filepath.Join(home, "pwned")
	rels := []string{"fam/var", "fam/var/tok", "alias", "alias/tok", "escape", "afile", "fam/nope", "fam/var/$(touch " + pwned + ")"}
	// the last one is not a valid relative path: the adapter refuses it before any shell
	if _, err := m.CheckDirs(ctx, root, rels); err == nil {
		t.Error("a path with a command substitution was looked at")
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Error("text from a path was run")
	}
	got, err := m.CheckDirs(ctx, root, rels[:7])
	if err != nil {
		t.Fatal(err)
	}
	ok, out := domain.DirCheck{Exists: true, Inside: true}, domain.DirCheck{Exists: true}
	want := []domain.DirCheck{ok, ok, ok, ok, out, {}, {}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("checks:\n got %+v\nwant %+v", got, want)
	}
	if got, err := m.CheckDirs(ctx, filepath.Join(home, "no-root"), []string{"fam/var"}); err != nil || got[0].Exists || got[0].Inside {
		t.Errorf("a root that is not there: %+v %v", got, err)
	}
}
