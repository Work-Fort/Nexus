package steprun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/cgroups/v3/cgroup2"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Detached starts each step outside the daemon, so that a restart of the daemon (a new
// version, say) does not touch a step in progress. The step runs under a small supervisor
// (this program's own "step-exec" command) that leaves the exit code in a status file.
// With Systemd, the supervisor is a transient systemd user unit: a control group of its
// own, which a stop of the daemon's service does not reach. Without, it is a process in a
// session of its own (enough where the daemon is not a systemd service, as in the tests).
type Detached struct {
	Exe     string // this program
	Systemd bool
	// Poll is how often the status file is looked for; Alive how often a step without a
	// status file is checked for still running.
	Poll, Alive time.Duration
}

var _ domain.StepRunner = (*Detached)(nil)

// NewDetached returns a launcher that uses exe as the supervisor.
func NewDetached(exe string, systemd bool) *Detached {
	return &Detached{Exe: exe, Systemd: systemd, Poll: 200 * time.Millisecond, Alive: 2 * time.Second}
}

// SystemdAvailable reports whether transient user units can be started here.
func SystemdAvailable(ctx context.Context) bool {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(c, "systemctl", "--user", "is-system-running").Output()
	state := strings.TrimSpace(string(out))
	return state == "running" || state == "degraded"
}

// Status is what the supervisor leaves when the step has ended.
type Status struct {
	Exit     int       `json:"exit"`
	Finished time.Time `json:"finished"`
	Timeout  bool      `json:"timeout,omitempty"` // the supervisor's own ceiling ended it
	// OOMKill: the step's control group counted a kill for memory (only looked at for a
	// step with a memory limit).
	OOMKill bool `json:"oom_kill,omitempty"`
	// Reason is a machine-readable cause (a cloud step's, design section 10).
	Reason string `json:"reason,omitempty"`
	// Error is a free-text cause for the job's error detail (a cloud step's: what the
	// stager or the provider said).
	Error string `json:"error,omitempty"`
}

// Detached is true: the steps outlive the daemon.
func (*Detached) Detached() bool { return true }

type watched struct {
	d      *Detached
	h      domain.StepHandle
	done   chan struct{}
	once   sync.Once
	code   int
	marker string
	// container: the step's named Podman container, removed when the step is stopped
	container string
	// exited: when the supervisor saw the command end, for a step found ended by Attach
	exited time.Time
}

// ExitedAt is when a step that was found ended did end.
func (w *watched) ExitedAt() (time.Time, bool) { return w.exited, !w.exited.IsZero() }

func (d *Detached) Start(ctx context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	if len(c.Argv) == 0 || c.StatusPath == "" || c.Name == "" {
		return nil, errors.New("a detached step needs a command, a name and a status path")
	}
	if err := os.MkdirAll(filepath.Dir(c.StatusPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(c.StatusPath) // the result of an earlier run of this step
	// The step gets the daemon's environment plus the tool's own, through a private file:
	// a transient unit would otherwise start with the user manager's environment.
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	for k, v := range c.Env {
		env[k] = v
	}
	envPath := c.StatusPath + ".env"
	b, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(envPath, b, 0o600); err != nil {
		return nil, err
	}
	// The command goes through a private file too, never the unit's command line: systemd
	// expands $VAR and ${VAR} in ExecStart (blanking a script's own shell expansions), and a
	// long inline script would make the command line too long.
	argvPath := c.StatusPath + ".argv"
	if b, err = json.Marshal(c.Argv); err != nil {
		return nil, err
	}
	if err := os.WriteFile(argvPath, b, 0o600); err != nil {
		return nil, err
	}
	sup := supervisorArgs(d.Exe, c, envPath, argvPath, d.Systemd && hasMemoryMax(c.Properties))
	h := domain.StepHandle{Status: c.StatusPath}
	if d.Systemd {
		h.Unit = c.Name + ".service"
		run, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		_ = exec.CommandContext(run, "systemctl", "--user", "reset-failed", h.Unit).Run() // a left-over of the same name
		args := stepUnitArgs(h.Unit, c, escapeDollars(sup))
		if out, err := exec.CommandContext(run, "systemd-run", args...).CombinedOutput(); err != nil {
			_ = os.Remove(argvPath)
			_ = os.Remove(envPath)
			return nil, fmt.Errorf("systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
		}
		if out, err := exec.CommandContext(run, "systemctl", "--user", "show", "-p", "MainPID", "--value", h.Unit).Output(); err == nil {
			h.PID, _ = strconv.Atoi(strings.TrimSpace(string(out)))
		}
	} else {
		cmd := exec.Command(sup[0], sup[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			_ = os.Remove(argvPath)
			_ = os.Remove(envPath)
			return nil, err
		}
		h.PID = cmd.Process.Pid
		go func() { _ = cmd.Wait() }() // reap it while this daemon lives; init does it otherwise
	}
	w := d.watch(h)
	w.container = c.ContainerName
	return w, nil
}

func (d *Detached) watch(h domain.StepHandle) *watched {
	w := &watched{d: d, h: h, done: make(chan struct{}), marker: h.Status}
	go w.poll()
	return w
}

func readStatus(path string) (Status, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Status{}, false
	}
	var st Status
	if json.Unmarshal(b, &st) != nil {
		return Status{}, false
	}
	return st, true
}

func (d *Detached) alive(h domain.StepHandle) bool {
	if h.Unit != "" {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(c, "systemctl", "--user", "is-active", h.Unit).Output()
		s := strings.TrimSpace(string(out))
		return s == "active" || s == "activating" || s == "deactivating" || s == "reloading"
	}
	if h.PID <= 1 {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(h.PID) + "/cmdline")
	return err == nil && strings.Contains(string(b), h.Status)
}

func (w *watched) finish(code int) {
	w.once.Do(func() { w.code = code; close(w.done) })
}

// poll waits for the status file. A step that is no longer running and left none (its
// supervisor was killed) ends with exit code -1.
func (w *watched) poll() {
	t := time.NewTicker(w.d.Poll)
	defer t.Stop()
	last := time.Now()
	for range t.C {
		select {
		case <-w.done:
			return
		default:
		}
		if st, ok := readStatus(w.h.Status); ok {
			w.finish(st.Exit)
			return
		}
		if time.Since(last) < w.d.Alive {
			continue
		}
		last = time.Now()
		if !w.d.alive(w.h) {
			time.Sleep(w.d.Poll) // the status file is written just before the supervisor exits
			if st, ok := readStatus(w.h.Status); ok {
				w.finish(st.Exit)
			} else {
				w.finish(-1)
			}
			return
		}
	}
}

// OOMKilled reports whether the supervisor recorded a kill for memory.
func (w *watched) OOMKilled() bool {
	st, ok := readStatus(w.h.Status)
	return ok && st.OOMKill
}

func hasMemoryMax(props []string) bool {
	for _, p := range props {
		if strings.HasPrefix(p, "MemoryMax=") {
			return true
		}
	}
	return false
}

// oomKills reads the oom_kill count of a cgroup's memory.events file. With "cgroup" it queries
// the process's own cgroup v2 via containerd/cgroups/v3/cgroup2.
func oomKills(events string) int {
	if events == "cgroup" {
		cgPath, err := cgroup2.PidGroupPath(os.Getpid())
		if err != nil {
			return 0
		}
		mgr, err := cgroup2.Load(cgPath)
		if err != nil {
			return 0
		}
		st, err := mgr.Stat()
		if err != nil || st.GetMemoryEvents() == nil {
			return 0
		}
		return int(st.GetMemoryEvents().GetOomKill())
	}
	b, err := os.ReadFile(events)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "oom_kill" {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return 0
}

func (w *watched) PID() int                  { return w.h.PID }
func (w *watched) Handle() domain.StepHandle { return w.h }
func (w *watched) Done() <-chan struct{}     { return w.done }
func (w *watched) ExitCode() int             { return w.code }

// Stop ends the step with everything it started: SIGTERM, then SIGKILL after a grace period.
func (w *watched) Stop(ctx context.Context) {
	if w.h.Unit != "" {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 40*time.Second)
		defer cancel()
		_ = exec.CommandContext(c, "systemctl", "--user", "stop", w.h.Unit).Run() // waits; systemd kills what is left after TimeoutStopSec
	} else if w.h.PID > 1 && w.d.alive(w.h) {
		_ = syscall.Kill(-w.h.PID, syscall.SIGTERM)
		t := time.NewTimer(10 * time.Second)
		select {
		case <-w.done:
		case <-t.C:
		}
		t.Stop()
		_ = syscall.Kill(-w.h.PID, syscall.SIGKILL)
	}
	if w.container != "" {
		RemoveContainer(ctx, w.container)
	}
	t := time.NewTimer(15 * time.Second)
	defer t.Stop()
	select {
	case <-w.done:
	case <-t.C:
		w.finish(-1)
	}
}

// Attach finds a step an earlier daemon started.
func (d *Detached) Attach(_ context.Context, h domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	if h.Status == "" {
		return nil, domain.StepGone
	}
	if st, ok := readStatus(h.Status); ok {
		w := &watched{d: d, h: h, done: make(chan struct{}), exited: st.Finished}
		w.finish(st.Exit)
		return w, domain.StepFinished
	}
	if !d.alive(h) {
		if st, ok := readStatus(h.Status); ok { // it ended between the two looks
			w := &watched{d: d, h: h, done: make(chan struct{}), exited: st.Finished}
			w.finish(st.Exit)
			return w, domain.StepFinished
		}
		return nil, domain.StepGone
	}
	return d.watch(h), domain.StepRunning
}

// RemoveContainer removes a step's Podman container left by an earlier runner.
func (*Detached) RemoveContainer(ctx context.Context, name string) { RemoveContainer(ctx, name) }

// KillOrphan ends a step left by an earlier runner that could not be attached to.
func (d *Detached) KillOrphan(ctx context.Context, pid int, marker string) bool {
	return Runner{}.KillOrphan(ctx, pid, marker)
}

// supervisorArgs is the "step-exec" command line of a step. It carries no part of the
// step's own command: that is in argvPath.
func supervisorArgs(exe string, c domain.StepCommand, envPath, argvPath string, memEvents bool) []string {
	sup := []string{exe, "step-exec", "--status", c.StatusPath, "--log", c.LogPath, "--dir", c.Dir, "--env-file", envPath,
		"--argv-file", argvPath, "--max-seconds", strconv.Itoa(c.MaxSeconds)}
	if memEvents {
		sup = append(sup, "--memory-events", "cgroup")
	}
	return sup
}

// escapeDollars doubles every "$" so that systemd's environment expansion of ExecStart
// gives the arguments back as they were (the supervisor's paths, which the step's name and
// working directory are part of).
func escapeDollars(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, "$", "$$")
	}
	return out
}

// readArgv reads (and removes) the JSON command file the daemon left for the supervisor.
func readArgv(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var argv []string
	if err := json.Unmarshal(b, &argv); err != nil {
		return nil, fmt.Errorf("step-exec: argv file: %w", err)
	}
	_ = os.Remove(path)
	return argv, nil
}

// Supervise is the "step-exec" command: run argv with its output in logPath, wait for it,
// and leave its exit code in statusPath (written to a temporary name, then renamed). It
// survives SIGTERM and SIGINT itself: whoever stops the step signals the whole group, the
// tool ends, and the supervisor still records how.
//
// memEvents names a cgroup memory.events file ("cgroup": the supervisor's own control
// group's); when given, a kill for memory counted there while the command ran is recorded.
//
// argvFile names a JSON file holding the command (a list of strings), read and removed
// before the command starts; without it, argv is the command.
func Supervise(statusPath, logPath, dir, envFile, argvFile string, maxSeconds int, memEvents string, argv []string) error {
	if argvFile != "" {
		if len(argv) != 0 {
			return errors.New("step-exec: a command is given both in an argv file and on the command line")
		}
		a, err := readArgv(argvFile)
		if err != nil {
			if statusPath != "" {
				_ = writeStatus(statusPath, Status{Exit: -1})
			}
			return err
		}
		argv = a
	}
	if len(argv) == 0 || statusPath == "" {
		return errors.New("step-exec: a status path and a command are needed")
	}
	// Caught, not ignored: an ignored signal would stay ignored in the tool (that is
	// inherited across exec), and the tool has to get SIGTERM to end in an orderly way.
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		for range sig { //nolint:revive // drained: the supervisor outlives the signal to record the exit code
		}
	}()
	write := func(st Status) error { return writeStatus(statusPath, st) }
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	if envFile != "" {
		b, err := os.ReadFile(envFile)
		if err != nil {
			_ = write(Status{Exit: -1})
			return err
		}
		env := map[string]string{}
		if err := json.Unmarshal(b, &env); err != nil {
			_ = write(Status{Exit: -1})
			return err
		}
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		_ = os.Remove(envFile)
	}
	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
			_ = write(Status{Exit: -1})
			return err
		}
		logf, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			_ = write(Status{Exit: -1})
			return err
		}
		defer func() { _ = logf.Close() }()
		cmd.Stdout, cmd.Stderr = logf, logf
	}
	oomBefore := 0
	if memEvents != "" {
		oomBefore = oomKills(memEvents)
	}
	if err := cmd.Start(); err != nil {
		_ = write(Status{Exit: -1})
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timedOut := false
	var limit <-chan time.Time
	if maxSeconds > 0 {
		t := time.NewTimer(time.Duration(maxSeconds) * time.Second)
		defer t.Stop()
		limit = t.C
	}
	var err error
	select {
	case err = <-done:
	case <-limit:
		// the ceiling holds also when no daemon watches: end the tool and what it started
		timedOut = true
		_ = syscall.Kill(0, syscall.SIGTERM) // the whole group; this process ignores it
		select {
		case err = <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			err = <-done
		}
	}
	code := cmd.ProcessState.ExitCode()
	if err != nil && code == 0 {
		code = -1
	}
	oom := memEvents != "" && oomKills(memEvents) > oomBefore
	return write(Status{Exit: code, Timeout: timedOut, OOMKill: oom})
}

// writeStatus leaves st in statusPath (written to a temporary name, then renamed).
func writeStatus(statusPath string, st Status) error {
	st.Finished = time.Now().UTC()
	b, _ := json.Marshal(st)
	tmp := statusPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statusPath)
}

// stepUnitArgs is the systemd-run argument list of a step's transient user unit. UMask=0077
// is set explicitly: the daemon's own unit settings do not carry over to transient units, so
// without it files and sockets a step creates could be group- or world-readable.
func stepUnitArgs(unit string, c domain.StepCommand, sup []string) []string {
	args := []string{"--user", "--quiet", "--collect", "--unit", unit, "--description", "nexus step",
		"--property=KillMode=control-group", "--property=TimeoutStopSec=20", "--property=UMask=0077"}
	if c.MaxSeconds > 0 {
		args = append(args, "--property=RuntimeMaxSec="+strconv.Itoa(c.MaxSeconds+60))
	}
	for _, p := range c.Properties {
		args = append(args, "--property="+p)
	}
	if c.ContainerName != "" {
		// a container outlives the podman client that started it: remove it whenever
		// the unit ends (done, stopped, timed out)
		args = append(args, "--property=ExecStopPost=/usr/bin/env podman rm -f --ignore --time 0 "+c.ContainerName)
	}
	return append(append(args, "--"), sup...)
}
