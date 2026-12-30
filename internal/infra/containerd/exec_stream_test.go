// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// shimProcess runs a command on this host behind containerd's real FIFO IO,
// as the runc shim does: it holds stdin's write end open until CloseIO, and
// Kill reaches only the process itself, not its children.
type shimProcess struct {
	t    *testing.T
	cmd  *exec.Cmd
	io   cio.IO
	done chan struct{} // closed when the process has exited

	mu      sync.Mutex
	stdin   *os.File // the held write end
	killed  bool
	deleted bool
}

func (p *shimProcess) Start(context.Context) error {
	open := func(path string, flag int) *os.File {
		if path == "" {
			return nil
		}
		f, err := os.OpenFile(path, flag, 0)
		if err != nil {
			p.t.Error(err)
		}
		return f
	}
	c := p.io.Config()
	p.mu.Lock()
	p.stdin = open(c.Stdin, os.O_RDWR) // also lets the read end open at once
	p.mu.Unlock()
	var files []*os.File
	if f := open(c.Stdin, os.O_RDONLY); f != nil {
		p.cmd.Stdin, files = f, append(files, f)
	}
	if f := open(c.Stdout, os.O_WRONLY); f != nil {
		p.cmd.Stdout, files = f, append(files, f)
	}
	if f := open(c.Stderr, os.O_WRONLY); f != nil {
		p.cmd.Stderr, files = f, append(files, f)
	}
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err := p.cmd.Start()
	for _, f := range files {
		_ = f.Close()
	}
	if err != nil {
		return err
	}
	p.t.Cleanup(func() { _ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL) })
	go func() {
		_ = p.cmd.Wait()
		close(p.done)
	}()
	return nil
}

func (p *shimProcess) Wait(ctx context.Context) (<-chan client.ExitStatus, error) {
	ch := make(chan client.ExitStatus, 1)
	go func() {
		select {
		case <-p.done:
			ch <- *client.NewExitStatus(uint32(p.cmd.ProcessState.ExitCode()), time.Now(), nil)
		case <-ctx.Done():
			ch <- *client.NewExitStatus(client.UnknownExitStatus, time.Time{}, ctx.Err())
		}
	}()
	return ch, nil
}

func (p *shimProcess) Kill(context.Context, syscall.Signal, ...client.KillOpts) error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	return p.cmd.Process.Kill()
}

func (p *shimProcess) CloseIO(context.Context, ...client.IOCloserOpts) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stdin.Close()
}

func (p *shimProcess) IO() cio.IO { return p.io }

func (p *shimProcess) Delete(context.Context, ...client.ProcessDeleteOpts) (*client.ExitStatus, error) {
	<-p.done
	p.mu.Lock()
	p.deleted = true
	if p.stdin != nil {
		_ = p.stdin.Close()
	}
	p.mu.Unlock()
	p.io.Cancel()
	p.io.Wait()
	return nil, p.io.Close()
}

// runShim runs script with opts and fails the test unless the process and its
// FIFOs are gone afterwards.
func runShim(t *testing.T, ctx context.Context, script string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error, *shimProcess) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	p := &shimProcess{t: t, cmd: exec.Command("sh", "-c", script), done: make(chan struct{})}
	start := time.Now()
	res, err := streamExec(ctx, func(_ context.Context, creator cio.Creator) (execProcess, error) {
		var err error
		p.io, err = creator("exec")
		return p, err
	}, opts, stdout, stderr)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("exec took %v", d)
	}
	select {
	case <-p.done:
	default:
		t.Error("the process still runs")
	}
	if !p.deleted {
		t.Error("the process was not deleted")
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("FIFOs left behind: %v", left)
	}
	return res, err, p
}

func TestExecProcessSpec(t *testing.T) {
	base := &specs.Process{Args: []string{"init"}, Cwd: "/", Env: []string{"PATH=/bin", "A=1", "B=2", "A=3"}}
	got := execProcessSpec(base, domain.ExecStreamOptions{Cmd: []string{"x", "y"}, Cwd: "/srv",
		Env: map[string]string{"A": "new=1", "Z": "", "C": "c"}})
	if !slices.Equal(got.Args, []string{"x", "y"}) || got.Cwd != "/srv" ||
		!slices.Equal(got.Env, []string{"PATH=/bin", "B=2", "A=new=1", "C=c", "Z="}) {
		t.Errorf("spec = %+v", got)
	}
	if !slices.Equal(base.Env, []string{"PATH=/bin", "A=1", "B=2", "A=3"}) || base.Cwd != "/" || base.Args[0] != "init" {
		t.Errorf("the container's own spec changed: %+v", base)
	}
	got = execProcessSpec(base, domain.ExecStreamOptions{Cmd: []string{"x"}})
	if got.Cwd != "/" || !slices.Equal(got.Env, base.Env) {
		t.Errorf("without cwd and env: %+v", got)
	}
}

func TestStreamExecStdinHalfClose(t *testing.T) {
	var stdout, stderr bytes.Buffer
	res, err, p := runShim(t, context.Background(), "cat; echo eof >&2; sleep 0.2; echo tail; exit 7",
		domain.ExecStreamOptions{Stdin: strings.NewReader("in\n")}, &stdout, &stderr)
	if err != nil || res != (domain.ExecStreamResult{ExitCode: 7}) || p.killed {
		t.Fatalf("%+v, %v, killed %v", res, err, p.killed)
	}
	if stdout.String() != "in\ntail\n" || stderr.String() != "eof\n" {
		t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
}

func TestStreamExecBinary(t *testing.T) {
	in := make([]byte, 1<<20)
	_, _ = rand.Read(in)
	copy(in, "\x00\xff\xfe\r\n\x80")
	var stdout, stderr bytes.Buffer
	res, err, _ := runShim(t, context.Background(), "tee /dev/stderr", domain.ExecStreamOptions{
		Stdin: bytes.NewReader(in), MaxInputBytes: 1 << 20, MaxOutputBytes: 2 << 20}, &stdout, &stderr)
	if err != nil || res != (domain.ExecStreamResult{}) {
		t.Fatalf("%+v, %v", res, err)
	}
	if !bytes.Equal(stdout.Bytes(), in) || !bytes.Equal(stderr.Bytes(), in) {
		t.Fatalf("bytes changed on the way: %d and %d of %d", stdout.Len(), stderr.Len(), len(in))
	}
}

// endless is a reader that never reaches EOF.
type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestStreamExecInputLimit(t *testing.T) {
	res, err, p := runShim(t, context.Background(), "cat >/dev/null; sleep 30",
		domain.ExecStreamOptions{Stdin: endless{}, MaxInputBytes: 100_000}, io.Discard, io.Discard)
	if !errors.Is(err, domain.ErrExecInputLimitExceeded) || res.ExitCode != -1 || res.TimedOut || !p.killed {
		t.Fatalf("%+v, %v, killed %v", res, err, p.killed)
	}
}

func TestStreamExecStdinErrorKills(t *testing.T) {
	broken := errors.New("connection lost")
	var stdout bytes.Buffer
	_, err, p := runShim(t, context.Background(), "cat; echo complete", domain.ExecStreamOptions{
		Stdin: io.MultiReader(strings.NewReader("half"), errReader{broken})}, &stdout, io.Discard)
	if !errors.Is(err, broken) || !p.killed || strings.Contains(stdout.String(), "complete") {
		t.Fatalf("err %v, killed %v, stdout %q", err, p.killed, stdout.String())
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestStreamExecOutputCapDrains(t *testing.T) {
	var stdout, stderr bytes.Buffer
	res, err, p := runShim(t, context.Background(), "head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2; exit 4",
		domain.ExecStreamOptions{MaxOutputBytes: 100_000}, &stdout, &stderr)
	if err != nil || res != (domain.ExecStreamResult{ExitCode: 4, Truncated: true}) || p.killed {
		t.Fatalf("%+v, %v, killed %v", res, err, p.killed)
	}
	if n := stdout.Len() + stderr.Len(); n != 100_000 {
		t.Fatalf("%d bytes got through", n)
	}
}

func TestStreamExecTimeoutAndCancel(t *testing.T) {
	// stdin stays blocked in the caller's reader throughout
	stdin, w := io.Pipe()
	defer w.Close() //nolint:errcheck // never fails
	var stdout bytes.Buffer
	res, err, p := runShim(t, context.Background(), "echo hi; sleep 30",
		domain.ExecStreamOptions{Stdin: stdin, Timeout: 300 * time.Millisecond}, &stdout, io.Discard)
	if err != nil || res != (domain.ExecStreamResult{ExitCode: -1, TimedOut: true}) || !p.killed || stdout.String() != "hi\n" {
		t.Fatalf("timeout: %+v, %v, killed %v, stdout %q", res, err, p.killed, stdout.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	res, err, p = runShim(t, ctx, "sleep 30", domain.ExecStreamOptions{Timeout: time.Minute}, io.Discard, io.Discard)
	if !errors.Is(err, context.Canceled) || res.TimedOut || res.ExitCode != -1 || !p.killed {
		t.Fatalf("cancel: %+v, %v, killed %v", res, err, p.killed)
	}

	// the caller's own deadline is not the exec's timeout
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err, _ = runShim(t, ctx, "sleep 30", domain.ExecStreamOptions{Timeout: time.Minute}, io.Discard, io.Discard)
	if !errors.Is(err, context.DeadlineExceeded) || res.TimedOut {
		t.Fatalf("caller's deadline: %+v, %v", res, err)
	}
}

// A child left in the background holds the output open, also after the
// command was killed.
func TestStreamExecTimeoutWithBackgroundChild(t *testing.T) {
	for _, script := range []string{"sleep 30 & echo hi", "sleep 30 & echo hi; wait"} {
		var stdout bytes.Buffer
		res, err, _ := runShim(t, context.Background(), script,
			domain.ExecStreamOptions{Timeout: 300 * time.Millisecond}, &stdout, io.Discard)
		if err != nil || !res.TimedOut || stdout.String() != "hi\n" {
			t.Fatalf("%s: %+v, %v, stdout %q", script, res, err, stdout.String())
		}
	}
}

func TestStreamExecIgnoredStdinAndNilOutput(t *testing.T) {
	stdin, w := io.Pipe()
	defer w.Close() //nolint:errcheck // never fails
	res, err, _ := runShim(t, context.Background(), "exit 3", domain.ExecStreamOptions{Stdin: stdin, MaxOutputBytes: 1}, nil, nil)
	if err != nil || res != (domain.ExecStreamResult{ExitCode: 3}) {
		t.Fatalf("%+v, %v", res, err)
	}
}
