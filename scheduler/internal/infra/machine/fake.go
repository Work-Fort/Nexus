package machine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nexus/internal/domain"
)

// Fake stands in for the test machine with a local directory, for tests and dry runs.
// Files in the directory: gufo.container (the unit), backup, journal.log, mem_available_gib,
// images (one reference per line), hold.install (while it exists a unit write waits), fail_start (a start fails when the unit holds this text),
// mock_cmd.json (argv of the mock server, with {port}, {slots}, {n_ctx}), port, mock.pid,
// state, restarts (one unit sha256 per restart).
type Fake struct {
	root string
	mu   sync.Mutex
	proc map[int]*exec.Cmd
}

var _ domain.Machine = (*Fake)(nil)

// NewFake returns the fake machine rooted at dir.
func NewFake(dir string) (*Fake, error) {
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("machine.fake_root %q is not a directory", dir)
	}
	return &Fake{root: dir, proc: map[int]*exec.Cmd{}}, nil
}

func (m *Fake) path(name string) string { return filepath.Join(m.root, name) }

func (m *Fake) shaOf(name string) (string, error) {
	b, err := os.ReadFile(m.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (m *Fake) read(name string) (string, error) {
	b, err := os.ReadFile(m.path(name))
	if err != nil {
		return "", fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	return string(b), nil
}

func (m *Fake) UnitSHA(context.Context) (string, error)    { return m.shaOf("gufo.container") }
func (m *Fake) BackupSHA(context.Context) (string, error)  { return m.shaOf("backup") }
func (m *Fake) ReadUnit(context.Context) (string, error)   { return m.read("gufo.container") }
func (m *Fake) ReadBackup(context.Context) (string, error) { return m.read("backup") }

func (m *Fake) copy(from, to string) error {
	b, err := os.ReadFile(m.path(from))
	if err == nil {
		err = os.WriteFile(m.path(to), b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	return nil
}

func (m *Fake) BackupUnit(context.Context) error    { return m.copy("gufo.container", "backup") }
func (m *Fake) RestoreBackup(context.Context) error { return m.copy("backup", "gufo.container") }

// holdInstall waits while the file hold.install exists: a unit write (an install) waits too,
// so that a test can pause or stop a job while it installs its server. The write goes on when
// the file is gone; a cancelled context ends the wait.
func (m *Fake) holdInstall(ctx context.Context) error {
	for {
		if _, err := os.Stat(m.path("hold.install")); err != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (m *Fake) WriteUnit(ctx context.Context, text string, mkdirs []string) error {
	if err := m.holdInstall(ctx); err != nil {
		return err
	}
	for _, d := range mkdirs {
		if err := os.MkdirAll(filepath.Join(m.root, "home", d), 0o700); err != nil {
			return fmt.Errorf("%w: %v", domain.ErrMachine, err)
		}
	}
	if err := os.WriteFile(m.path("gufo.container"), []byte(text), 0o600); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	return nil
}

// stopMock ends the mock server named in mock.pid, whoever started it.
func (m *Fake) stopMock() {
	b, err := os.ReadFile(m.path("mock.pid"))
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	m.mu.Lock()
	cmd := m.proc[pid]
	delete(m.proc, pid)
	m.mu.Unlock()
	if cmd != nil {
		_ = cmd.Wait()
	} else {
		for i := 0; i < 100 && syscall.Kill(pid, 0) == nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = os.Remove(m.path("mock.pid"))
}

func (m *Fake) RestartService(ctx context.Context) error {
	if _, err := os.Stat(m.path("engine.active")); err == nil {
		m.appendLine("conflicts", "model server started while the engine runs")
	}
	m.stopMock()
	text, err := m.read("gufo.container")
	if err != nil {
		return err
	}
	sha, _ := m.UnitSHA(ctx)
	m.appendLine("restarts", sha)
	if fail, err := os.ReadFile(m.path("fail_start")); err == nil && strings.Contains(text, strings.TrimSpace(string(fail))) {
		return os.WriteFile(m.path("state"), []byte("failed"), 0o600)
	}
	sum, err := domain.SummarizeUnit(text)
	if err != nil {
		return os.WriteFile(m.path("state"), []byte("failed"), 0o600)
	}
	slots, nctx := sum.Sessions, sum.Context
	if slots == 0 {
		slots = 4
	}
	if nctx == 0 {
		nctx = 204800
	}
	if err := m.spawnMock(slots, nctx); err != nil {
		return err
	}
	_ = os.WriteFile(m.path("state"), []byte("active"), 0o600)
	ram := "0"
	if mm := regexp.MustCompile(`--cache-ram-bytes (\d+)`).FindStringSubmatch(text); mm != nil {
		ram = mm[1]
	}
	m.LogLine("event=configured capacity_bytes=" + ram + " ram_cache=enabled")
	return nil
}

// spawnMock starts the mock model server, as the command in mock_cmd.json says, on the
// machine's port, and records its pid in mock.pid.
func (m *Fake) spawnMock(slots, nctx int) error {
	port, err := m.read("port")
	if err != nil {
		return err
	}
	var argv []string
	raw, err := m.read("mock_cmd.json")
	if err != nil || json.Unmarshal([]byte(raw), &argv) != nil || len(argv) == 0 {
		return fmt.Errorf("%w: mock_cmd.json is missing or empty", domain.ErrMachine)
	}
	rep := strings.NewReplacer("{port}", strings.TrimSpace(port), "{slots}", strconv.Itoa(slots), "{n_ctx}", strconv.Itoa(nctx))
	for i := range argv {
		argv[i] = rep.Replace(argv[i])
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = null.Close() }()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // survives this process; stopped through mock.pid
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: start mock server: %v", domain.ErrMachine, err)
	}
	m.mu.Lock()
	m.proc[cmd.Process.Pid] = cmd
	m.mu.Unlock()
	_ = os.WriteFile(m.path("mock.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	return nil
}

func (m *Fake) appendLine(name, line string) {
	f, err := os.OpenFile(m.path(name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Close()
}

// LogLine appends a line to the fake journal with the current time.
func (m *Fake) LogLine(text string) {
	m.appendLine("journal.log", time.Now().Format("2006-01-02 15:04:05")+" "+text)
}

// Companion units are files named companion-<unit> holding "active" or "inactive"; a unit
// without a file is active. Every stop and start is a line in companions.log. The file
// fail_companion names a unit that does not change state.
func (m *Fake) setCompanion(unit, verb, state string) error {
	if !domain.ValidUnitName(unit) {
		return fmt.Errorf("%w: bad companion unit name", domain.ErrMachine)
	}
	m.appendLine("companions.log", verb+" "+unit)
	if fail, err := os.ReadFile(m.path("fail_companion")); err == nil && strings.TrimSpace(string(fail)) == unit {
		return nil // the command "worked", the unit did not follow
	}
	return os.WriteFile(m.path("companion-"+unit), []byte(state), 0o600)
}

func (m *Fake) StopCompanion(_ context.Context, unit string) error {
	return m.setCompanion(unit, "stop", "inactive")
}

func (m *Fake) StartCompanion(_ context.Context, unit string) error {
	return m.setCompanion(unit, "start", "active")
}

func (m *Fake) CompanionActive(_ context.Context, unit string) (bool, error) {
	if !domain.ValidUnitName(unit) {
		return false, fmt.Errorf("%w: bad companion unit name", domain.ErrMachine)
	}
	b, err := os.ReadFile(m.path("companion-" + unit))
	return err != nil || strings.TrimSpace(string(b)) == "active", nil
}

func (m *Fake) ServiceState(context.Context) (string, error) {
	b, err := os.ReadFile(m.path("state"))
	if err != nil {
		return "inactive", nil
	}
	return strings.TrimSpace(string(b)), nil
}

// The file "images" lists the images in the store, one per line: a reference, optionally
// followed by its id. An image without an id has the sha256 of its reference as its id.
func (m *Fake) ImageExists(ctx context.Context, ref string) (bool, error) {
	id, err := m.ImageID(ctx, ref)
	return id != "", err
}

func (m *Fake) ImageID(_ context.Context, ref string) (string, error) {
	b, _ := os.ReadFile(m.path("images"))
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != ref {
			continue
		}
		if len(f) > 1 && domain.ValidImageID(f[1]) {
			return f[1], nil
		}
		return domain.SHA256Text(ref), nil
	}
	return "", nil
}

// StopService stops the mock server. The file fail_stop makes the stop do nothing.
func (m *Fake) StopService(context.Context) error {
	m.appendLine("stops", "stop")
	if _, err := os.Stat(m.path("fail_stop")); err == nil {
		return nil
	}
	m.stopMock()
	return os.WriteFile(m.path("state"), []byte("inactive"), 0o600)
}

func (m *Fake) MemAvailableGiB(context.Context) (float64, error) {
	b, err := os.ReadFile(m.path("mem_available_gib"))
	if errors.Is(err, os.ErrNotExist) {
		return 64, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	if err != nil {
		return 0, fmt.Errorf("%w: unreadable memory value", domain.ErrMachine)
	}
	return f, nil
}

func (m *Fake) Now(context.Context) (string, error) {
	return time.Now().Format("2006-01-02 15:04:05"), nil
}

func (m *Fake) Journal(_ context.Context, since string) (domain.JournalCounts, error) {
	out := domain.JournalCounts{Counts: map[string]int{}}
	f, err := os.Open(m.path("journal.log"))
	if err != nil {
		return out, nil
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 20 || line[:19] < since {
			continue
		}
		body := line[20:]
		if strings.Contains(body, "event=configured") { // the last one: the server as it was last started
			out.Configured = kvTokens(body)
		}
		if mm := journalEventRE.FindStringSubmatch(body); mm != nil {
			out.Counts[mm[1]+":"+mm[2]]++
		}
		if strings.Contains(body, "byte_capacity") {
			out.ByteCapacity++
		}
	}
	return out, nil
}

// The engine is a unit that is active while the file engine.active holds its name; the mock
// model server stands in for what runs inside it (and shares mock.pid with the baseline's
// server, so that two servers on the port would show). Every start and stop is a line in
// engine.log (with the command line as JSON). A start or stop that finds the other server
// running is a line in the file conflicts. Switches, as files in the machine's directory:
// engine_exit (the unit exits at once: it never becomes active), engine_hang (the unit
// is active and the server never answers), engine_health_delay_ms (the server answers
// that many milliseconds after the start), fail_engine_stop (a stop does nothing).

// StartEngine starts the engine's unit.
func (m *Fake) StartEngine(_ context.Context, run domain.EngineRun) error {
	if !domain.ValidUnitName(run.Unit) || len(run.Argv) == 0 {
		return fmt.Errorf("%w: bad engine start", domain.ErrMachine)
	}
	argv, _ := json.Marshal(run.Argv)
	m.appendLine("engine.log", "start "+run.Unit+" "+string(argv))
	if st, _ := os.ReadFile(m.path("state")); strings.TrimSpace(string(st)) == "active" {
		if _, err := os.Stat(m.path("mock.pid")); err == nil {
			m.appendLine("conflicts", "engine started while the model server runs")
		}
	}
	if _, err := os.Stat(m.path("engine_exit")); err == nil {
		return nil
	}
	if err := os.WriteFile(m.path("engine.active"), []byte(run.Unit), 0o600); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	if _, err := os.Stat(m.path("engine_hang")); err == nil {
		return nil
	}
	m.LogLine("event=engine_started unit=" + run.Unit)
	if b, err := os.ReadFile(m.path("engine_health_delay_ms")); err == nil {
		if ms, _ := strconv.Atoi(strings.TrimSpace(string(b))); ms > 0 {
			go func() {
				time.Sleep(time.Duration(ms) * time.Millisecond)
				if _, err := os.Stat(m.path("engine.active")); err != nil {
					return // stopped meanwhile
				}
				if _, err := os.Stat(m.path("mock.pid")); err != nil {
					_ = m.spawnMock(4, 204800)
				}
			}()
			return nil
		}
	}
	return m.spawnMock(4, 204800)
}

// StopEngine stops the engine's unit; the baseline's server is not touched.
func (m *Fake) StopEngine(_ context.Context, unit string) error {
	if !domain.ValidUnitName(unit) {
		return fmt.Errorf("%w: bad engine unit name", domain.ErrMachine)
	}
	m.appendLine("engine.log", "stop "+unit)
	if _, err := os.Stat(m.path("fail_engine_stop")); err == nil {
		return nil
	}
	if b, err := os.ReadFile(m.path("engine.active")); err == nil && strings.TrimSpace(string(b)) == unit {
		m.stopMock()
		_ = os.Remove(m.path("engine.active"))
	}
	return nil
}

// EngineActive reports whether the unit is active.
// CheckDirs looks at the directories under <fake root>/fs/<root>: the fake machine has the
// directories a test makes there, with real symbolic links.
func (m *Fake) CheckDirs(_ context.Context, root string, rels []string) ([]domain.DirCheck, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("%w: bad directory check", domain.ErrMachine)
	}
	base := filepath.Join(m.root, "fs", root)
	rr, rootErr := filepath.EvalSymlinks(base)
	res := make([]domain.DirCheck, len(rels))
	for i, rel := range rels {
		if !domain.ValidModelRel(rel) {
			return nil, fmt.Errorf("%w: bad directory check", domain.ErrMachine)
		}
		if rootErr != nil {
			continue
		}
		p, err := filepath.EvalSymlinks(filepath.Join(base, rel))
		if err != nil {
			continue
		}
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			continue
		}
		res[i] = domain.DirCheck{Exists: true, Inside: p == rr || strings.HasPrefix(p+"/", rr+"/")}
	}
	return res, nil
}

func (m *Fake) EngineActive(_ context.Context, unit string) (bool, error) {
	if !domain.ValidUnitName(unit) {
		return false, fmt.Errorf("%w: bad engine unit name", domain.ErrMachine)
	}
	b, err := os.ReadFile(m.path("engine.active"))
	return err == nil && strings.TrimSpace(string(b)) == unit, nil
}

// Close stops the mock server and reaps every mock this instance started.
func (m *Fake) Close() error {
	m.stopMock()
	m.mu.Lock()
	defer m.mu.Unlock()
	for pid, cmd := range m.proc {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = cmd.Wait()
		delete(m.proc, pid)
	}
	return nil
}

// ServerJournal writes the lines of the file journal.log between since and until to dest.
// The fake does not compress: the file holds plain text under the same name. The file
// fail_server_journal makes a capture fail with the code it holds (journal_failed if empty).
func (m *Fake) ServerJournal(_ context.Context, unit, since, until, dest string, limit int64) (domain.ServerJournalResult, error) {
	if !domain.ValidUnitName(unit) || !domain.ValidStamp(since) || !domain.ValidStamp(until) || limit < 1 || !filepath.IsAbs(dest) {
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "bad_request"}
	}
	if b, err := os.ReadFile(m.path("fail_server_journal")); err == nil {
		code := strings.TrimSpace(string(b))
		if code == "" {
			code = "journal_failed"
		}
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: code}
	}
	var out []byte
	if b, err := os.ReadFile(m.path("journal.log")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if len(line) >= 19 && line[:19] >= since && line[:19] < until {
				out = append(out, line...)
				out = append(out, '\n')
			}
		}
	}
	res := domain.ServerJournalResult{}
	if int64(len(out)) > limit {
		out, res.Truncated = out[:limit], true
	}
	res.Bytes = int64(len(out))
	tmp := dest + ".tmp"
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "write_failed"}
	}
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "write_failed"}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "write_failed"}
	}
	return res, nil
}

// Zone returns the daemon's own offset: the fake machine is this computer.
func (m *Fake) Zone(context.Context) (string, error) { return time.Now().Format("-07:00"), nil }
