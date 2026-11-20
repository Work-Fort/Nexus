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

// SSHConfig says how to reach the test machine and where its unit lives.
type SSHConfig struct {
	Wrapper string        // a script called as: wrapper '<bash script>'
	Unit    string        // unit path, relative to the remote home directory
	Backup  string        // backup path, relative to the remote home directory
	Service string        // the systemd user service
	Timeout time.Duration // per command
}

// SSH runs a fixed set of commands on the test machine through the wrapper script. The only
// job-derived text that reaches the remote shell is the base64 of the rendered unit,
// validated volume directories and a validated image reference.
type SSH struct {
	cfg SSHConfig
	pre string
}

var _ domain.Machine = (*SSH)(nil)

var serviceRE = regexp.MustCompile(`^[A-Za-z0-9_.@-]+\.service$`)

// NewSSH checks the configuration and returns the adapter.
func NewSSH(cfg SSHConfig) (*SSH, error) {
	if st, err := os.Stat(cfg.Wrapper); err != nil || st.IsDir() {
		return nil, fmt.Errorf("machine.ssh_wrapper %q is not a file", cfg.Wrapper)
	}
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
	return &SSH{cfg: cfg, pre: pre}, nil
}

// run executes one fixed script. Exit status 255 is ssh itself failing and is retried.
func (m *SSH) run(ctx context.Context, script string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = m.cfg.Timeout
	}
	last := ""
	for attempt := 0; attempt < 3; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		cmd := exec.CommandContext(cctx, m.cfg.Wrapper, m.pre+script)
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

func (m *SSH) UnitSHA(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `sha256sum "$U" | cut -d" " -f1`, 0)
	if err != nil {
		return "", err
	}
	return shaOf(out)
}

func (m *SSH) BackupSHA(ctx context.Context) (string, error) {
	out, err := m.run(ctx, `if [ -f "$B" ]; then sha256sum "$B" | cut -d" " -f1; else echo none; fi`, 0)
	if err != nil {
		return "", err
	}
	return shaOf(out)
}

func (m *SSH) ReadUnit(ctx context.Context) (string, error) { return m.run(ctx, `cat "$U"`, 0) }

func (m *SSH) ReadBackup(ctx context.Context) (string, error) { return m.run(ctx, `cat "$B"`, 0) }

func (m *SSH) BackupUnit(ctx context.Context) error {
	_, err := m.run(ctx, `mkdir -p "$(dirname "$B")" && cp -f "$U" "$B"`, 0)
	return err
}

func (m *SSH) RestoreBackup(ctx context.Context) error {
	_, err := m.run(ctx, `cp -f "$B" "$U"`, 0)
	return err
}

func (m *SSH) WriteUnit(ctx context.Context, text string, mkdirs []string) error {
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
func (m *SSH) RestartService(ctx context.Context) error {
	_, err := m.run(ctx, `systemctl --user daemon-reload && { systemctl --user stop "$S"; `+
		`systemctl --user reset-failed "$S" 2>/dev/null; systemctl --user start --no-block "$S"; }`, max(3*time.Minute, m.cfg.Timeout))
	return err
}

func (m *SSH) ServiceState(ctx context.Context) (string, error) {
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

func (m *SSH) ImageExists(ctx context.Context, ref string) (bool, error) {
	if !domain.ValidImageRef(ref) {
		return false, fmt.Errorf("%w (bad image reference)", domain.ErrMachine)
	}
	out, err := m.run(ctx, "if podman image exists "+ref+"; then echo yes; else echo no; fi", 0)
	return strings.TrimSpace(out) == "yes", err
}

func (m *SSH) MemAvailableGiB(ctx context.Context) (float64, error) {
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

func (m *SSH) Now(ctx context.Context) (string, error) {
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
func (m *SSH) Journal(ctx context.Context, since string) (domain.JournalCounts, error) {
	if !domain.ValidStamp(since) {
		return domain.JournalCounts{}, fmt.Errorf("%w (bad journal start time)", domain.ErrMachine)
	}
	out, err := m.run(ctx, `J() { journalctl --user -u "$S" --since "`+since+`" --no-pager -o cat; }; `+
		`echo @@configured; J | grep -m1 'event=configured' | grep -oE '[a-z_]+=[A-Za-z0-9_./:-]+' | tr '\n' ' '; echo; `+
		`echo @@counts; J | sed -nE 's/.*(capture_refused|snapshot[a-z_]*).*reason=([a-z_]+).*/\1 \2/p' | sort | uniq -c | sed -E 's/^ +//'; `+
		`echo @@byte_capacity; J | grep -c byte_capacity || true`, 0)
	if err != nil {
		return domain.JournalCounts{}, err
	}
	return parseJournal(strings.NewReader(out)), nil
}

func (m *SSH) Close() error { return nil }
