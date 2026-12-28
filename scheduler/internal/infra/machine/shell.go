package machine

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// ShellConfig says where the model server's unit lives and how commands reach its machine.
type ShellConfig struct {
	Wrapper string        // SSH only: a script called as: wrapper '<command>'; the command runs under any login shell (see RemoteCommand)
	Unit    string        // unit path, relative to the home directory on the test machine
	Backup  string        // backup path, relative to that home directory
	Service string        // the systemd user service
	Timeout time.Duration // per command
}

// Shell controls the test machine with a fixed set of bash commands. It has two forms: local
// (the daemon runs on the test machine, as the user that owns the model server's unit) and
// SSH (the commands go through a wrapper script to another machine). The only job-derived
// text that reaches the shell is the base64 of the rendered unit, validated volume
// directories and a validated image reference.
type Shell struct {
	cfg  ShellConfig
	pre  string
	argv func(script string) []string
	// remote: the commands go through the wrapper (the SSH form).
	remote bool
}

var _ domain.Machine = (*Shell)(nil)

var serviceRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]+\.service$`)

// NewSSH returns the adapter that reaches the test machine through the wrapper script.
func NewSSH(cfg ShellConfig) (*Shell, error) {
	if st, err := os.Stat(cfg.Wrapper); err != nil || st.IsDir() {
		return nil, fmt.Errorf("machine.ssh_wrapper %q is not a file", cfg.Wrapper)
	}
	wrapper := cfg.Wrapper
	m, err := newShell(cfg, func(script string) []string { return []string{wrapper, RemoteCommand(script)} })
	if m != nil {
		m.remote = true
	}
	return m, err
}

// RemoteCommand wraps a bash script so that any login shell on the far side runs it with
// bash. sshd hands a command to the account's login shell, which may not be a POSIX shell
// (fish, say). The wrapping uses only what every such shell reads the same way: one
// single-quoted word without quotes or backslashes inside. The script itself travels as
// base64 and is decoded and run by bash; its exit status is the command's.
func RemoteCommand(script string) string {
	return `bash -c 'eval "$(echo ` + base64.StdEncoding.EncodeToString([]byte(script)) + ` | base64 -d)"'`
}

// NewLocal returns the adapter for a daemon that runs on the test machine itself: the same
// commands, run by a local bash, with no SSH.
func NewLocal(cfg ShellConfig) (*Shell, error) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		return nil, errors.New("machine.kind local needs bash on PATH")
	}
	return newShell(cfg, func(script string) []string { return []string{bash, "-c", script} })
}

func newShell(cfg ShellConfig, argv func(string) []string) (*Shell, error) {
	if !domain.ValidRelPath(cfg.Unit) || !domain.ValidRelPath(cfg.Backup) {
		return nil, errors.New("machine.unit and machine.backup must be plain paths relative to the home directory")
	}
	if !serviceRE.MatchString(cfg.Service) {
		return nil, errors.New("machine.service must be a service unit name")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = time.Minute
	}
	pre := fmt.Sprintf(`set -u; U="$HOME/%s"; B="$HOME/%s"; S=%s; `, cfg.Unit, cfg.Backup, cfg.Service)
	return &Shell{cfg: cfg, pre: pre, argv: argv}, nil
}

// Exec runs one fixed script on the machine, locally or over ssh, and returns its output. It
// is the command channel other adapters that act on this machine (the GPU clocks) share.
func (m *Shell) Exec(ctx context.Context, script string) (string, error) {
	return m.run(ctx, script, 0)
}

// run executes one fixed script. Exit status 255 is ssh itself failing and is retried.
func (m *Shell) run(ctx context.Context, script string, timeout time.Duration) (string, error) {
	return m.try(ctx, script, timeout, 3)
}

// try is run with a number of attempts: a long read-only scan is tried once.
func (m *Shell) try(ctx context.Context, script string, timeout time.Duration, attempts int) (string, error) {
	return m.tryIn(ctx, script, nil, timeout, attempts)
}

// tryIn is try with data on the script's standard input (a script is one argument of a command
// line, which is limited to 128 KiB; a big file goes by stdin).
func (m *Shell) tryIn(ctx context.Context, script string, stdin []byte, timeout time.Duration, attempts int) (string, error) {
	if timeout <= 0 {
		timeout = m.cfg.Timeout
	}
	last := ""
	for attempt := 0; attempt < attempts; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		argv := m.argv(m.pre + script)
		cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		err := cmd.Run()
		// read the deadline before cancel: cancel alone makes cctx.Err() non-nil, which used
		// to report every failure, a quick non-zero exit included, as a timeout
		deadline := errors.Is(cctx.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil {
			return stdout.String(), nil
		}
		var exit *exec.ExitError
		switch {
		case deadline:
			last = "timeout"
		case errors.As(err, &exit) && exit.ExitCode() >= 0:
			last = "exit " + strconv.Itoa(exit.ExitCode())
			if exit.ExitCode() != 255 {
				return "", fmt.Errorf("%w (%s)", domain.ErrMachine, last)
			}
		case ctx.Err() != nil:
			last = "cancelled"
		default:
			last = "not started"
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	return "", fmt.Errorf("%w (%s)", domain.ErrMachine, last)
}

func shaOf(out string) (string, error) {
	s := strings.TrimSpace(out)
	if s == "none" {
		return "", nil
	}
	if !domain.ValidSHA256(s) {
		return "", fmt.Errorf("%w (unexpected sha256 output)", domain.ErrMachine)
	}
	return s, nil
}

func (m *Shell) UnitSHA(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `sha256sum "$U" | cut -d" " -f1`, 0)
	if err != nil {
		return "", err
	}
	return shaOf(out)
}

func (m *Shell) BackupSHA(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `if [ -f "$B" ]; then sha256sum "$B" | cut -d" " -f1; else echo none; fi`, 0)
	if err != nil {
		return "", err
	}
	return shaOf(out)
}

func (m *Shell) ReadUnit(ctx context.Context) (string, error) { return m.run(ctx, `cat "$U"`, 0) }

func (m *Shell) ReadBackup(ctx context.Context) (string, error) { return m.run(ctx, `cat "$B"`, 0) }

func (m *Shell) BackupUnit(ctx context.Context) error {
	_, err := m.run(ctx, `mkdir -p "$(dirname "$B")" && cp -f "$U" "$B"`, 0)
	return err
}

func (m *Shell) RestoreBackup(ctx context.Context) error {
	_, err := m.run(ctx, `cp -f "$B" "$U"`, 0)
	return err
}

func (m *Shell) WriteUnit(ctx context.Context, text string, mkdirs []string) error {
	var sb strings.Builder
	for _, d := range mkdirs {
		if !domain.ValidRelPath(d) {
			return fmt.Errorf("%w (bad volume directory)", domain.ErrMachine)
		}
		fmt.Fprintf(&sb, `mkdir -p "$HOME/%s" && `, d)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	fmt.Fprintf(&sb, `printf %%s %s | base64 -d > "$U.nexus-new" && mv -f "$U.nexus-new" "$U"`, b64)
	_, err := m.run(ctx, sb.String(), 0)
	return err
}

// RestartService stops the service and starts it without waiting: the runner waits for the
// server's health itself. reset-failed clears the unit's start-rate counter (StartLimitBurst)
// so back-to-back jobs can start.
func (m *Shell) RestartService(ctx context.Context) error {
	_, err := m.run(ctx, `systemctl --user daemon-reload && { systemctl --user stop "$S"; `+
		`systemctl --user reset-failed "$S" 2>/dev/null; systemctl --user start --no-block "$S"; }`, max(3*time.Minute, m.cfg.Timeout))
	return err
}

// companion checks a unit name before it goes into a command.
func companion(unit string) error {
	if !domain.ValidUnitName(unit) {
		return fmt.Errorf("%w (bad companion unit name)", domain.ErrMachine)
	}
	return nil
}

func (m *Shell) StopCompanion(ctx context.Context, unit string) error {
	if err := companion(unit); err != nil {
		return err
	}
	_, err := m.run(ctx, `systemctl --user stop `+unit, max(2*time.Minute, m.cfg.Timeout))
	return err
}

func (m *Shell) StartCompanion(ctx context.Context, unit string) error {
	if err := companion(unit); err != nil {
		return err
	}
	_, err := m.run(ctx, `systemctl --user reset-failed `+unit+` 2>/dev/null; systemctl --user start `+unit, max(2*time.Minute, m.cfg.Timeout))
	return err
}

func (m *Shell) CompanionActive(ctx context.Context, unit string) (bool, error) {
	if err := companion(unit); err != nil {
		return false, err
	}
	out, err := m.run(ctx, `systemctl --user is-active `+unit+` || true`, 0)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) == "active", nil
}

// engineUnit checks an engine unit's name before it goes into a command.
func engineUnit(unit string) error {
	if !domain.ValidUnitName(unit) {
		return fmt.Errorf("%w (bad engine unit name)", domain.ErrMachine)
	}
	return nil
}

var enginePropRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*=[A-Za-z0-9_.:%+/-]+$`)

var defaultEngineProperties = []struct{ key, val string }{
	{"MemorySwapMax", "0"},
	{"OOMScoreAdjust", "500"},
	{"ManagedOOMMemoryPressure", "kill"},
}

// engineStartScript is the command that starts the engine's transient unit: systemd-run
// with the command line as separate, quoted words. reset-failed first clears a failed unit
// of the same name that an earlier run left (--collect removes it from now on).
func engineStartScript(run domain.EngineRun) string {
	words := quoteAll(run.Argv)
	stopSec, post := 120, ""
	if run.Container != "" {
		// Stopping a unit ends the container CLI, not necessarily the container: its monitor
		// process lives in a scope of its own and the container goes on holding the machine's
		// memory. So the unit removes its container whenever it ends, however it ends
		// (ExecStopPost runs after a kill too); the queue also stops and removes it by name and
		// checks that it is gone. The unit's stop time is the container's: systemd sends SIGTERM
		// when the stop starts and SIGKILL to the container CLI after TimeoutStopSec, and the
		// ExecStopPost then removes the container with no further wait (--time 0), so the time to
		// a hard kill is stop_timeout_s in all, not that and a second wait for the container.
		t := max(run.StopTimeoutS, 1)
		stopSec = t
		post = ` --property=` + quote("ExecStopPost=/usr/bin/env podman rm -f --ignore --time 0 "+run.Container)
	}
	overrides := make(map[string]string, len(run.Properties))
	var overrideOrder []string
	for _, prop := range run.Properties {
		k, v, ok := strings.Cut(prop, "=")
		if !ok || k == "Slice" {
			// engines always run in the engine slice: on a node with a cloud account
			// it is a metadata-blocked workload cgroup, so it cannot be overridden
			continue
		}
		if _, seen := overrides[k]; !seen {
			overrideOrder = append(overrideOrder, k)
		}
		overrides[k] = v
	}
	var propArgs strings.Builder
	defaultKeys := make(map[string]bool, len(defaultEngineProperties))
	for _, d := range defaultEngineProperties {
		defaultKeys[d.key] = true
		val := d.val
		if ov, ok := overrides[d.key]; ok {
			val = ov
		}
		propArgs.WriteString(` --property=`)
		propArgs.WriteString(quote(d.key + "=" + val))
	}
	for _, k := range overrideOrder {
		if !defaultKeys[k] {
			propArgs.WriteString(` --property=`)
			propArgs.WriteString(quote(k + "=" + overrides[k]))
		}
	}
	return `systemctl --user reset-failed ` + run.Unit + ` 2>/dev/null; systemd-run --user --quiet --unit=` + quote(strings.TrimSuffix(run.Unit, ".service")) +
		` --slice=` + quote(rootdomain.EngineSlice) + ` --collect --property=` + quote("TimeoutStopSec="+strconv.Itoa(stopSec)) + ` --property=UMask=0077` + propArgs.String() + post + ` --property=` + quote("Description=nexus engine") + ` -- ` + words
}

// StartEngine runs the command line as a transient user unit and returns without waiting
// for the server inside.
func (m *Shell) StartEngine(ctx context.Context, run domain.EngineRun) error {
	if err := engineUnit(run.Unit); err != nil {
		return err
	}
	if len(run.Argv) == 0 || len(run.Argv) > 200 {
		return fmt.Errorf("%w (bad engine command line)", domain.ErrMachine)
	}
	for _, a := range run.Argv {
		if a == "" || strings.ContainsRune(a, 0) || len(a) > 1000 {
			return fmt.Errorf("%w (bad engine command line)", domain.ErrMachine)
		}
	}
	if run.Container != "" && !domain.ValidContainerName(run.Container) {
		return fmt.Errorf("%w (bad container name)", domain.ErrMachine)
	}
	for _, p := range run.Properties {
		if !enginePropRE.MatchString(p) {
			return fmt.Errorf("%w (bad engine unit property)", domain.ErrMachine)
		}
	}
	_, err := m.run(ctx, engineStartScript(run), max(2*time.Minute, m.cfg.Timeout))
	return err
}

// maxWriteFile is the most a WriteFile takes.
const maxWriteFile = 256 << 10

// WriteFile writes a file on the machine: the directory, a temporary name, a rename.
func (m *Shell) WriteFile(ctx context.Context, path string, data []byte) error {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\x00\n") || len(path) > 500 || len(data) > maxWriteFile {
		return fmt.Errorf("%w (bad file write)", domain.ErrMachine)
	}
	dir := path[:strings.LastIndex(path, "/")+1]
	tmp := path + ".nexus-new"
	script := `mkdir -p ` + quote(dir) + ` && printf %s ` + base64.StdEncoding.EncodeToString(data) + ` | base64 -d > ` + quote(tmp) +
		` && chmod 644 ` + quote(tmp) + ` && mv -f ` + quote(tmp) + ` ` + quote(path)
	_, err := m.run(ctx, script, 0)
	return err
}

// containersScript lists every container, one line each: name, image, state, then the two
// engine labels and the instance label, separated by tabs.
const containersScript = `podman ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Label "` + domain.LabelEngine + `"}}\t{{.Label "` + domain.LabelJob + `"}}\t{{.Label "` + domain.LabelInstance + `"}}'`

// Containers lists the machine's containers, running or not.
func (m *Shell) Containers(ctx context.Context) ([]domain.EngineContainer, error) {
	out, err := m.run(ctx, containersScript, 0)
	if err != nil {
		return nil, err
	}
	var res []domain.EngineContainer
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if (len(f) != 5 && len(f) != 6) || f[0] == "" {
			continue
		}
		c := domain.EngineContainer{Name: strings.Split(f[0], ",")[0], Image: f[1], Running: f[2] == "running", Engine: f[3], Job: f[4]}
		if len(f) == 6 {
			c.Instance = f[5]
		}
		res = append(res, c)
	}
	return res, nil
}

// StopContainer stops the container by name: SIGTERM, then SIGKILL after timeoutS seconds.
func (m *Shell) StopContainer(ctx context.Context, name string, timeoutS int) error {
	if !domain.ValidContainerName(name) || timeoutS < 1 || timeoutS > 600 {
		return fmt.Errorf("%w (bad container stop)", domain.ErrMachine)
	}
	_, err := m.run(ctx, `podman stop --ignore -t `+strconv.Itoa(timeoutS)+` `+quote(name)+` >/dev/null 2>&1; true`, max(time.Duration(timeoutS+60)*time.Second, m.cfg.Timeout))
	return err
}

// RemoveContainer removes the container by name, killing it first if it runs.
func (m *Shell) RemoveContainer(ctx context.Context, name string) error {
	if !domain.ValidContainerName(name) {
		return fmt.Errorf("%w (bad container name)", domain.ErrMachine)
	}
	_, err := m.run(ctx, `podman rm -f --ignore `+quote(name)+` >/dev/null 2>&1; true`, max(2*time.Minute, m.cfg.Timeout))
	return err
}

// dirCheckScript prints one word per directory: ok, outside (it resolves, through symbolic
// links, to a place outside the root) or missing. Every path is a quoted word.
func dirCheckScript(root string, rels []string) string {
	var b strings.Builder
	b.WriteString(`rr=$(realpath -e -- ` + quote(root) + ` 2>/dev/null) || rr=; `)
	b.WriteString(`chk() { [ -n "$rr" ] || { echo missing; return; }; p=$(realpath -e -- "$rr/$1" 2>/dev/null) || { echo missing; return; }; [ -d "$p" ] || { echo missing; return; }; case "$p/" in "$rr"/*) echo ok;; *) echo outside;; esac; }; `)
	for _, rel := range rels {
		b.WriteString("chk " + quote(rel) + "; ")
	}
	return b.String()
}

// CheckDirs asks the machine whether each directory under root exists and stays inside root.
func (m *Shell) CheckDirs(ctx context.Context, root string, rels []string) ([]domain.DirCheck, error) {
	if !strings.HasPrefix(root, "/") || strings.ContainsRune(root, 0) || len(rels) > 32 {
		return nil, fmt.Errorf("%w (bad directory check)", domain.ErrMachine)
	}
	for _, r := range rels {
		if !domain.ValidModelRel(r) {
			return nil, fmt.Errorf("%w (bad directory check)", domain.ErrMachine)
		}
	}
	out, err := m.run(ctx, dirCheckScript(root, rels), 0)
	if err != nil {
		return nil, err
	}
	words := strings.Fields(out)
	if len(words) != len(rels) {
		return nil, fmt.Errorf("%w (the directory check answered %d words for %d directories)", domain.ErrMachine, len(words), len(rels))
	}
	res := make([]domain.DirCheck, len(rels))
	for i, w := range words {
		res[i] = domain.DirCheck{Exists: w == "ok" || w == "outside", Inside: w == "ok"}
	}
	return res, nil
}

// engineLogScript prints the end of an engine's output: the journal of the unit's present
// run (its invocation), else the container's log. The output is cut to the last maxBytes.
func engineLogScript(unit, container string, tail int, maxBytes int64) string {
	n, mx := strconv.Itoa(tail), strconv.FormatInt(maxBytes, 10)
	var b strings.Builder
	b.WriteString(`u=` + quote(unit) + `; id=$(systemctl --user show -p InvocationID --value "$u" 2>/dev/null); `)
	b.WriteString(`if [ -n "$id" ]; then out=$(journalctl --user -u "$u" "_SYSTEMD_INVOCATION_ID=$id" -n ` + n + ` --no-pager -o short-iso 2>/dev/null | tail -c ` + mx + `); `)
	b.WriteString(`else out=$(journalctl --user -u "$u" -n ` + n + ` --no-pager -o short-iso 2>/dev/null | tail -c ` + mx + `); fi; `)
	if container != "" {
		b.WriteString(`[ -n "$out" ] || out=$(podman logs --tail ` + n + ` ` + quote(container) + ` 2>&1 | tail -c ` + mx + `); `)
	}
	b.WriteString(`printf '%s\n' "$out"`)
	return b.String()
}

// EngineLog reads the end of the engine's journal (or container log) on the machine.
func (m *Shell) EngineLog(ctx context.Context, unit, container string, tail int, maxBytes int64) ([]byte, error) {
	if err := engineUnit(unit); err != nil {
		return nil, err
	}
	if (container != "" && !domain.ValidContainerName(container)) || tail < 1 || tail > 100000 || maxBytes < 1 || maxBytes > 64<<20 {
		return nil, fmt.Errorf("%w (bad engine log request)", domain.ErrMachine)
	}
	out, err := m.run(ctx, engineLogScript(unit, container, tail, maxBytes), 0)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// StopEngine stops the unit (systemctl waits for it) and clears a failed state. A unit
// that is not there is not an error.
func (m *Shell) StopEngine(ctx context.Context, unit string) error {
	if err := engineUnit(unit); err != nil {
		return err
	}
	_, err := m.run(ctx, `systemctl --user stop `+unit+` 2>/dev/null; systemctl --user reset-failed `+unit+` 2>/dev/null; true`, max(3*time.Minute, m.cfg.Timeout))
	return err
}

// EngineActive reports whether the unit is running, or still going down (so that a stop is
// not taken as done too early).
func (m *Shell) EngineActive(ctx context.Context, unit string) (bool, error) {
	if err := engineUnit(unit); err != nil {
		return false, err
	}
	out, err := m.run(ctx, `systemctl --user is-active `+unit+` || true`, 0)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(out) {
	case "active", "activating", "deactivating", "reloading":
		return true, nil
	}
	return false, nil
}

// StopService stops the model server's service; systemctl waits for the stop.
func (m *Shell) StopService(ctx context.Context) error {
	_, err := m.run(ctx, `systemctl --user stop "$S"`, max(3*time.Minute, m.cfg.Timeout))
	return err
}

func (m *Shell) ServiceState(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `systemctl --user is-active "$S" || true`, 0)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(out)
	if !regexp.MustCompile(`^[a-z-]{1,24}$`).MatchString(s) {
		return "unknown", nil
	}
	return s, nil
}

func (m *Shell) ImageExists(ctx context.Context, ref string) (bool, error) {
	if !domain.ValidImageRef(ref) {
		return false, fmt.Errorf("%w (bad image reference)", domain.ErrMachine)
	}
	out, err := m.run(ctx, "if podman image exists "+ref+"; then echo yes; else echo no; fi", 0)
	return strings.TrimSpace(out) == "yes", err
}

// ImageID asks the image store for the id of ref. "podman image inspect" reads the local
// store only: it never contacts a registry.
func (m *Shell) ImageID(ctx context.Context, ref string) (string, error) {
	if !domain.ValidImageRef(ref) {
		return "", fmt.Errorf("%w (bad image reference)", domain.ErrMachine)
	}
	out, err := m.run(ctx, "podman image inspect --format '{{.Id}}' "+ref+" 2>/dev/null || true", 0)
	if err != nil {
		return "", err
	}
	id := strings.TrimPrefix(strings.TrimSpace(out), "sha256:")
	if id == "" {
		return "", nil
	}
	if !domain.ValidImageID(id) {
		return "", fmt.Errorf("%w (unexpected image id)", domain.ErrMachine)
	}
	return id, nil
}

func (m *Shell) MemAvailableGiB(ctx context.Context) (float64, error) {
	out, err := m.run(ctx, `awk '/^MemAvailable:/ {printf "%.2f\n", $2/1048576}' /proc/meminfo`, 0)
	if err != nil {
		return 0, err
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(out), 64)
	if err != nil {
		return 0, fmt.Errorf("%w (unexpected meminfo output)", domain.ErrMachine)
	}
	return f, nil
}

func (m *Shell) Now(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `date "+%F %T"`, 0)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(out)
	if !domain.ValidStamp(s) {
		return "", fmt.Errorf("%w (unexpected date output)", domain.ErrMachine)
	}
	return s, nil
}

// Journal counts log lines on the test machine and returns only the counts and the
// key=value tokens of the event=configured line: no log text leaves the machine.
func (m *Shell) Journal(ctx context.Context, since string) (domain.JournalCounts, error) {
	if !domain.ValidStamp(since) {
		return domain.JournalCounts{}, fmt.Errorf("%w (bad journal start time)", domain.ErrMachine)
	}
	out, err := m.run(ctx, `J() { journalctl --user -u "$S" --since "`+since+`" --no-pager -o cat; }; `+
		`echo @@configured; J | grep 'event=configured' | tail -n 1 | grep -oE '[a-z_]+=[A-Za-z0-9_./:-]+' | tr '\n' ' '; echo; `+
		`echo @@counts; J | sed -nE 's/.*(capture_refused|snapshot[a-z_]*).*reason=([a-z_]+).*/\1 \2/p' | sort | uniq -c | sed -E 's/^ +//'; `+
		`echo @@byte_capacity; J | grep -c byte_capacity || true`, 0)
	if err != nil {
		return domain.JournalCounts{}, err
	}
	return parseJournal(strings.NewReader(out)), nil
}

var (
	destRE = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,400}\.zst$`)
	zoneRE = regexp.MustCompile(`^[+-][01][0-9]:[0-5][0-9]$`)
)

// ServerJournalLevel is the zstd level of the saved journal. Level 19 compresses a few
// percent better but runs near 3 MB/s on one thread, and the next job waits for it;
// level 12 is about five times faster at nearly the same size.
const ServerJournalLevel = 12

// maxJournalBytes is the largest cap accepted (limits.server_journal_max_mib tops at 4096).
const maxJournalBytes = int64(4096) << 20

// journalCaptureScript builds the command that saves a unit's journal. Every value in it is
// validated by the caller; the quoting is a second line of defence. The journal goes from
// journalctl through zstd into a temporary file on the machine; the script prints one result
// line ("@@ok BYTES TRUNCATED" or "@@err CODE"), nothing of the journal. The output is cut
// at limit bytes (one more is read, to tell a cut from an exact fit).
func journalCaptureScript(unit, since, until, dest string, limit int64) string {
	dir := dest[:strings.LastIndex(dest, "/")]
	fail := func(code string) string { return `{ rm -f "$T"; echo '@@err ` + code + `'; exit 0; }` }
	return fmt.Sprintf(`set -o pipefail; D='%s'; F='%s'; T="$F.tmp"; `+
		`command -v zstd >/dev/null 2>&1 || { echo '@@err zstd_missing'; exit 0; }; `+
		`command -v journalctl >/dev/null 2>&1 || { echo '@@err journal_failed'; exit 0; }; `+
		`mkdir -p "$D" 2>/dev/null || { echo '@@err write_failed'; exit 0; }; `+
		`journalctl --user -u '%s' --since '%s' --until '%s' -o short-iso-precise --no-pager 2>/dev/null `+
		`| zstd -q -T1 -%d -c 2>/dev/null | head -c %d > "$T" 2>/dev/null; st=("${PIPESTATUS[@]}"); `+
		`n=$(stat -c %%s "$T" 2>/dev/null) || %s; cut=0; `+
		`if [ "$n" -gt %d ]; then truncate -s %d "$T" 2>/dev/null || %s; n=%d; cut=1; `+
		`elif [ "${st[0]}" -ne 0 ]; then %s; `+
		`elif [ "${st[1]}" -ne 0 ]; then %s; fi; `+
		`mv -f "$T" "$F" 2>/dev/null || %s; echo "@@ok $n $cut"`,
		dir, dest, unit, since, until, ServerJournalLevel, limit+1,
		fail("write_failed"), limit, limit, fail("write_failed"), limit,
		fail("journal_failed"), fail("zstd_failed"), fail("write_failed"))
}

var journalResultRE = regexp.MustCompile(`(?m)^@@(?:ok ([0-9]{1,15}) ([01])|err ([a-z_]{1,24}))$`)

// ServerJournal saves the unit's journal for [since, until) as zstd on the machine.
func (m *Shell) ServerJournal(ctx context.Context, unit, since, until, dest string, limit int64) (domain.ServerJournalResult, error) {
	if !domain.ValidUnitName(unit) || !domain.ValidStamp(since) || !domain.ValidStamp(until) ||
		!destRE.MatchString(dest) || strings.Contains(dest, "..") || limit < 1 || limit > maxJournalBytes {
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "bad_request"}
	}
	out, err := m.run(ctx, journalCaptureScript(unit, since, until, dest, limit), max(10*time.Minute, m.cfg.Timeout))
	if err != nil {
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "journal_failed"}
	}
	r := journalResultRE.FindStringSubmatch(out)
	switch {
	case r == nil:
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: "journal_failed"}
	case r[3] != "":
		return domain.ServerJournalResult{}, &domain.CaptureError{Code: r[3]}
	}
	n, _ := strconv.ParseInt(r[1], 10, 64)
	return domain.ServerJournalResult{Bytes: n, Truncated: r[2] == "1"}, nil
}

// Zone returns the machine's UTC offset.
func (m *Shell) Zone(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `date +%:z`, 0)
	if err != nil {
		return "", err
	}
	z := strings.TrimSpace(out)
	if !zoneRE.MatchString(z) {
		return "", fmt.Errorf("%w (unexpected date output)", domain.ErrMachine)
	}
	return z, nil
}

func (m *Shell) Close() error { return nil }

// quoteArgv writes an argument list as one bash command: every word single-quoted.
func quoteArgv(argv []string) string {
	words := make([]string, len(argv))
	for i, a := range argv {
		words[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return "exec " + strings.Join(words, " ")
}

// Run runs a resource's command (see domain.ResourceCommands). The local form runs argv
// itself, with no shell at all. The SSH form hands the wrapper a one-line script that runs
// the same argv, every word quoted, so that the command runs on the machine the daemon
// controls, as the user the wrapper logs in as. The arguments come from the configuration,
// never from a job. The output is dropped, and the command is tried once: its exit status is
// the answer, an ssh failure (255) included.
func (m *Shell) Run(ctx context.Context, argv []string, timeout time.Duration) (int, error) {
	if len(argv) == 0 || argv[0] == "" {
		return -1, errors.New("no command")
	}
	if timeout <= 0 {
		timeout = m.cfg.Timeout
	}
	full := argv
	if m.remote {
		full = m.argv(quoteArgv(argv))
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, full[0], full[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	deadline := errors.Is(cctx.Err(), context.DeadlineExceeded)
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	switch {
	case deadline:
		return -1, errors.New("timeout")
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode(), nil
	case ctx.Err() != nil:
		return -1, errors.New("cancelled")
	}
	return -1, errors.New("not started")
}
