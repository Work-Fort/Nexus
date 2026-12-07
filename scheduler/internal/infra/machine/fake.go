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
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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
// that many milliseconds after the start), fail_engine_stop (a stop does nothing),
// engine_stop_delay_ms (a stop takes that many milliseconds, the unit active meanwhile: an engine
// that ignores SIGTERM).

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
	m.putContainer(fakeContainer{EngineContainer: containerOfArgv(run), Unit: run.Unit, Mock: true})
	m.fakeEngineCat(run.Argv)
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
	if b, err := os.ReadFile(m.path("engine_stop_delay_ms")); err == nil {
		if ms, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && ms > 0 {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
	}
	if _, err := os.Stat(m.path("fail_engine_stop")); err == nil {
		return nil
	}
	if b, err := os.ReadFile(m.path("engine.active")); err == nil && strings.TrimSpace(string(b)) == unit {
		_ = os.Remove(m.path("engine.active"))
		if _, err := os.Stat(m.path("container_survives_unit")); err == nil {
			return nil // the unit is gone, the container and the server in it are not
		}
		for _, c := range m.listContainers() {
			if c.Unit == unit {
				m.dropContainer(c)
			}
		}
		m.stopMock()
	}
	return nil
}

// The engine's container, as files under containers/ (one JSON file each, so that a test
// can plant a stray one). Switches, as files in the machine's directory:
// container_survives_unit (stopping the unit leaves the container running, with its server),
// container_survives_stop (podman stop does not end it) and container_survives_all (nothing
// does: podman rm -f leaves it too). Every container stop and removal is a line in engine.log.
type fakeContainer struct {
	domain.EngineContainer
	Unit string `json:"unit,omitempty"`
	Mock bool   `json:"mock,omitempty"` // the mock server stands for the server in it
}

// containerOfArgv reads the container a command line starts: the name and labels it gives
// and the image (the first word that is not a flag of "podman run" or its value).
func containerOfArgv(run domain.EngineRun) domain.EngineContainer {
	c := domain.EngineContainer{Name: run.Container, Running: true}
	withValue := map[string]bool{"--device": true, "--memory": true, "-v": true, "-e": true, "-p": true, "--name": true, "--label": true, "--group-add": true, "--ulimit": true, "--tmpfs": true}
	for i := 2; i < len(run.Argv); i++ {
		a := run.Argv[i]
		switch {
		case a == "--label" && i+1 < len(run.Argv):
			i++
			if k, v, ok := strings.Cut(run.Argv[i], "="); ok {
				switch k {
				case domain.LabelEngine:
					c.Engine = v
				case domain.LabelJob:
					c.Job = v
				case domain.LabelInstance:
					c.Instance = v
				}
			}
		case a == "--name" && i+1 < len(run.Argv):
			i++
			c.Name = run.Argv[i]
		case withValue[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			c.Image = a
			return c
		}
	}
	return c
}

func (m *Fake) containerFile(name string) string {
	return filepath.Join(m.root, "containers", name+".json")
}

func (m *Fake) putContainer(c fakeContainer) {
	if c.Name == "" || !domain.ValidContainerName(c.Name) {
		return
	}
	_ = os.MkdirAll(filepath.Join(m.root, "containers"), 0o700)
	b, _ := json.Marshal(c)
	_ = os.WriteFile(m.containerFile(c.Name), b, 0o600)
}

func (m *Fake) listContainers() []fakeContainer {
	files, _ := filepath.Glob(filepath.Join(m.root, "containers", "*.json"))
	var out []fakeContainer
	for _, f := range files {
		var c fakeContainer
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &c) == nil && c.Name != "" {
			out = append(out, c)
		}
	}
	return out
}

// dropContainer removes the container; the server in it goes with it.
func (m *Fake) dropContainer(c fakeContainer) {
	_ = os.Remove(m.containerFile(c.Name))
	if c.Mock {
		m.stopMock()
	}
}

// Containers lists the machine's containers.
func (m *Fake) Containers(_ context.Context) ([]domain.EngineContainer, error) {
	var out []domain.EngineContainer
	for _, c := range m.listContainers() {
		out = append(out, c.EngineContainer)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// StopContainer stops the container unless a switch says it does not stop.
func (m *Fake) StopContainer(_ context.Context, name string, timeoutS int) error {
	if !domain.ValidContainerName(name) || timeoutS < 1 {
		return fmt.Errorf("%w: bad container stop", domain.ErrMachine)
	}
	m.appendLine("engine.log", "container-stop "+name)
	for _, sw := range []string{"container_survives_stop", "container_survives_all"} {
		if _, err := os.Stat(m.path(sw)); err == nil {
			return nil
		}
	}
	for _, c := range m.listContainers() {
		if c.Name == name {
			m.dropContainer(c)
		}
	}
	return nil
}

// RemoveContainer removes the container unless a switch says nothing removes it.
func (m *Fake) RemoveContainer(_ context.Context, name string) error {
	if !domain.ValidContainerName(name) {
		return fmt.Errorf("%w: bad container name", domain.ErrMachine)
	}
	m.appendLine("engine.log", "container-rm "+name)
	if _, err := os.Stat(m.path("container_survives_all")); err == nil {
		return nil
	}
	for _, c := range m.listContainers() {
		if c.Name == name {
			m.dropContainer(c)
		}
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

// EngineLog returns the end of the file engine_log of the fake machine (the engine's output).
func (m *Fake) EngineLog(_ context.Context, unit, container string, tail int, maxBytes int64) ([]byte, error) {
	if !domain.ValidUnitName(unit) || (container != "" && !domain.ValidContainerName(container)) || tail < 1 || maxBytes < 1 {
		return nil, fmt.Errorf("%w: bad engine log request", domain.ErrMachine)
	}
	b, err := os.ReadFile(m.path("engine_log"))
	if err != nil {
		return nil, nil
	}
	lines := strings.SplitAfter(string(b), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > tail {
		lines = lines[len(lines)-tail:]
	}
	out := strings.Join(lines, "")
	if int64(len(out)) > maxBytes {
		out = out[int64(len(out))-maxBytes:]
	}
	return []byte(out), nil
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

// WriteFile writes the file where the path says (the fake machine shares this host's file
// system for the job directories) and notes it in engine.log.
func (m *Fake) WriteFile(_ context.Context, path string, data []byte) error {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\x00\n") || len(data) > 256<<10 {
		return fmt.Errorf("%w: bad file write", domain.ErrMachine)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	tmp := path + ".nexus-new"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrMachine, err)
	}
	m.appendLine("engine.log", "write-file "+path+" "+strconv.Itoa(len(data)))
	return nil
}

// fakeEngineCat stands for an engine whose command is "cat FILE...": each FILE that is the
// target of a -v mount of the command line is read from its source on this machine and added
// to the engine's output (engine_log). Any other command does nothing.
func (m *Fake) fakeEngineCat(argv []string) {
	withValue := map[string]bool{"--device": true, "--memory": true, "-v": true, "-e": true, "-p": true, "--name": true, "--label": true, "--group-add": true, "--ulimit": true, "--tmpfs": true}
	mounts := map[string]string{}
	for i := 2; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-v" && i+1 < len(argv):
			i++
			if f := strings.Split(argv[i], ":"); len(f) >= 2 {
				mounts[f[1]] = f[0]
			}
		case withValue[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			cmd := argv[i+1:] // a is the image
			if len(cmd) == 0 || cmd[0] != "cat" {
				return
			}
			for _, target := range cmd[1:] {
				if src, ok := mounts[target]; ok {
					if b, err := os.ReadFile(src); err == nil {
						m.appendLine("engine_log", strings.TrimSuffix(string(b), "\n"))
					}
				}
			}
			return
		}
	}
}

// FakeIsRAM is the fake machine's answer to whether a build workspace root is on a RAM
// disk: yes, unless the file "not_ram" is in the fake directory.
func FakeIsRAM(fakeRoot string) func(string) (bool, error) {
	return func(string) (bool, error) {
		_, err := os.Stat(filepath.Join(fakeRoot, "not_ram"))
		return err != nil, nil
	}
}
