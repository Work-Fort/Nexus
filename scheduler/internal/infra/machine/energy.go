package machine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// maxProbeOutput is how much of a probe's output is read: one short JSON line.
const maxProbeOutput = 4096

// EnergyProbe reads the machine's energy counter by running a configured program (an
// absolute path first, no shell) that prints one JSON line with "energy_uj" and
// "energy_range_uj".
type EnergyProbe struct {
	Cmd     domain.CommandOutput
	Argv    []string
	Timeout time.Duration
}

var _ domain.EnergyMeter = EnergyProbe{}

// Read runs the probe once. The reading has no time: the caller stamps it.
func (p EnergyProbe) Read(ctx context.Context) (domain.EnergyReading, error) {
	out, exit, err := p.Cmd.Output(ctx, p.Argv, p.Timeout, maxProbeOutput)
	if err != nil {
		return domain.EnergyReading{}, fmt.Errorf("energy probe: %w", err)
	}
	if exit != 0 {
		return domain.EnergyReading{}, fmt.Errorf("energy probe: the program exited with status %d", exit)
	}
	e, r, err := domain.ParseEnergyLine(out)
	if err != nil {
		return domain.EnergyReading{}, fmt.Errorf("energy probe: %w", err)
	}
	return domain.EnergyReading{EnergyUJ: e, RangeUJ: r}, nil
}

// limitWriter keeps the first max bytes written and drops the rest.
type limitWriter struct {
	buf bytes.Buffer
	max int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// Output runs a program as Run does and returns what it printed on its standard output (see
// domain.CommandOutput). Standard error is dropped.
func (m *Shell) Output(ctx context.Context, argv []string, timeout time.Duration, maxBytes int) ([]byte, int, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, -1, errors.New("no command")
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
	out := &limitWriter{max: maxBytes}
	cmd.Stdout = out
	err := cmd.Run()
	deadline := errors.Is(cctx.Err(), context.DeadlineExceeded)
	if err == nil {
		return out.buf.Bytes(), 0, nil
	}
	var exit *exec.ExitError
	switch {
	case deadline:
		return nil, -1, errors.New("timeout")
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return out.buf.Bytes(), exit.ExitCode(), nil
	case ctx.Err() != nil:
		return nil, -1, errors.New("cancelled")
	}
	return nil, -1, errors.New("not started")
}

// Output implements domain.CommandOutput for the fake machine: whatever argv is, the answer
// is the content of the file "energy" in its directory (a missing file: the program is not
// found, exit status 127; the file "energy_error": it cannot be started).
func (m *Fake) Output(ctx context.Context, _ []string, _ time.Duration, maxBytes int) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, -1, err
	}
	if _, err := os.Stat(filepath.Join(m.root, "energy_error")); err == nil {
		return nil, -1, errors.New("not started")
	}
	b, err := os.ReadFile(filepath.Join(m.root, "energy"))
	if err != nil {
		return nil, 127, nil
	}
	if maxBytes > 0 && len(b) > maxBytes {
		b = b[:maxBytes]
	}
	return b, 0, nil
}
