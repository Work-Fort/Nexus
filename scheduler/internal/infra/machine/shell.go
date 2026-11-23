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

	"nexus/internal/domain"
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
}

var _ domain.Machine = (*Shell)(nil)

var serviceRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]+\.service$`)

// NewSSH returns the adapter that reaches the test machine through the wrapper script.
func NewSSH(cfg ShellConfig) (*Shell, error) {
	if st, err := os.Stat(cfg.Wrapper); err != nil || st.IsDir() {
		return nil, fmt.Errorf("machine.ssh_wrapper %q is not a file", cfg.Wrapper)
	}
	wrapper := cfg.Wrapper
	return newShell(cfg, func(script string) []string { return []string{wrapper, RemoteCommand(script)} })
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
	if timeout <= 0 {
		timeout = m.cfg.Timeout
	}
	last := ""
	for attempt := 0; attempt < 3; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		argv := m.argv(m.pre + script)
		cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 5 * time.Second
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		err := cmd.Run()
		cancel()
		if err == nil {
			return stdout.String(), nil
		}
		var exit *exec.ExitError
		switch {
		case cctx.Err() != nil:
			last = "timeout"
		case errors.As(err, &exit):
			last = "exit " + strconv.Itoa(exit.ExitCode())
			if exit.ExitCode() != 255 {
				return "", fmt.Errorf("%w (%s)", domain.ErrMachine, last)
			}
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

func (m *Shell) Close() error { return nil }
