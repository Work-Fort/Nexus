// SPDX-License-Identifier: Apache-2.0
// Package stager is nexus-stager's work inside a cloud task (design 7.4): the init
// container fetches the manifest and source, the main container runs the steps and
// uploads their status and outputs. cmd/nexus-stager is a thin wrapper around it.
package stager

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
)

// Exit codes of the stager itself (a failing step's own code wins).
const (
	exitStagerError = 70  // stager could not do its job (bad manifest, upload failed)
	exitTimeout     = 124 // a step ran past its timeout
	exitInterrupted = 128 + int(syscall.SIGTERM)
	uploadAttempts  = 3
)

// Defaults of the Stager's grace periods. The provider decides how long a task
// really has after its SIGTERM, and may kill it sooner than these allow.
const (
	defaultStopGrace    = 60 * time.Second
	defaultTimeoutGrace = 10 * time.Second
	defaultUploadGrace  = 15 * time.Second
)

// Stager runs one cloud task. Root is the shared volume (/nexus in a task).
type Stager struct {
	Root    string
	Client  *http.Client
	Now     func() time.Time
	Out     io.Writer // the task's log: markers and step output
	Self    string    // path of this binary, copied by Init
	Backoff time.Duration
	// Owner is the main container's numeric user ("<uid>" or "<uid>:<gid>",
	// cloudstage.OwnerEnv). Empty means unknown; see handOver.
	Owner string
	// StopGrace is how long a step may take to exit after SIGTERM when the task
	// is interrupted (Run's context is cancelled), before its process group is
	// killed. A step's stop_grace_s goes before it. 0: 60s.
	StopGrace time.Duration
	// TimeoutGrace is the same for a step past its timeout; never more than the
	// step's stop grace. 0: 10s.
	TimeoutGrace time.Duration
	// UploadGrace bounds the status and output uploads of an interrupted task,
	// together, from when its step has ended. 0: 15s.
	UploadGrace time.Duration
	killWait    time.Duration
	chown       func(path string, uid, gid int) error // os.Lchown; tests replace it
}

func (s *Stager) path(p ...string) string { return filepath.Join(append([]string{s.Root}, p...)...) }

func (s *Stager) logf(format string, a ...any) {
	_, _ = fmt.Fprintf(s.Out, "nexus-stager: "+format+"\n", a...)
}

// Init is the init container: copy this binary into the volume, fetch and
// keep the manifest, then (unless the start deadline has passed) download,
// verify and unpack the source, and finally hand the volume to the main
// container's user. It returns the process exit code.
func (s *Stager) Init(ctx context.Context, manifestURL string) int {
	if manifestURL == "" {
		s.logf("%s is not set", cloudstage.ManifestEnv)
		return exitStagerError
	}
	var owner *cloudstage.Owner
	if s.Owner != "" {
		o, err := cloudstage.ParseOwner(s.Owner)
		if err != nil {
			s.logf("%s: %v", cloudstage.OwnerEnv, err)
			return exitStagerError
		}
		owner = &o
	}
	for _, d := range []string{cloudstage.BinDir, cloudstage.WorkDir, cloudstage.ArtifactsDir} {
		if err := os.MkdirAll(s.path(d), 0o755); err != nil {
			s.logf("create %s: %v", d, err)
			return exitStagerError
		}
	}
	if s.Self != "" {
		if err := copyFile(s.Self, s.path(cloudstage.BinDir, cloudstage.StagerBinName), 0o755); err != nil {
			s.logf("copy stager binary: %v", err)
			return exitStagerError
		}
	}
	body, err := cloudstage.Get(ctx, s.Client, manifestURL)
	if err != nil {
		// An expired manifest URL lands here: the task stops at init (design 7.10).
		s.logf("fetch manifest: %v", err)
		return exitStagerError
	}
	raw, err := io.ReadAll(io.LimitReader(body, 1<<20+1))
	_ = body.Close()
	if err != nil {
		s.logf("read manifest: %v", err)
		return exitStagerError
	}
	m, err := cloudstage.DecodeManifest(bytes.NewReader(raw))
	if err != nil {
		s.logf("%v", err)
		return exitStagerError
	}
	if err := os.WriteFile(s.path(cloudstage.ManifestFile), raw, 0o600); err != nil {
		s.logf("keep manifest: %v", err)
		return exitStagerError
	}
	if m.Expired(s.Now()) {
		// The main container still reads the manifest to learn it has nothing to run.
		s.logf("start deadline %s has passed; not staging", m.StartDeadline.UTC().Format(time.RFC3339))
	} else if err := s.fetchSource(ctx, m); err != nil {
		s.logf("source: %v", err)
		return exitStagerError
	}
	if err := s.handOver(owner); err != nil {
		s.logf("hand the volume to the main container's user: %v", err)
		return exitStagerError
	}
	return 0
}

// handOver makes the volume usable by the main container, which may run as
// any user while this init container runs as root.
//
// With a known owner every entry is chowned to it and keeps its tight mode
// (manifest 0600, directories 0755).
//
// Without one (the image's USER is a name or is not known to Nexus) the
// volume is opened to every user: the root, workspace and artifacts
// directories and everything unpacked under them become world-writable, and
// the manifest becomes 0644. The volume is private to the task: only this
// task's two containers mount it, and the main container already holds the
// manifest URL in its environment, so a readable manifest exposes no
// pre-signed URL its processes could not fetch anyway.
func (s *Stager) handOver(owner *cloudstage.Owner) error {
	if owner != nil {
		chown := s.chown
		if chown == nil {
			chown = os.Lchown
		}
		return filepath.WalkDir(s.Root, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return chown(p, owner.UID, owner.GID)
		})
	}
	if err := os.Chmod(s.Root, 0o777); err != nil {
		return err
	}
	if err := os.Chmod(s.path(cloudstage.ManifestFile), 0o644); err != nil {
		return err
	}
	for _, d := range []string{cloudstage.WorkDir, cloudstage.ArtifactsDir} {
		err := filepath.WalkDir(s.path(d), func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch {
			case e.IsDir():
				return os.Chmod(p, 0o777)
			case e.Type().IsRegular():
				info, err := e.Info()
				if err != nil {
					return err
				}
				mode := fs.FileMode(0o666)
				if info.Mode()&0o111 != 0 {
					mode = 0o777
				}
				return os.Chmod(p, mode)
			}
			return nil // the unpack writes no other kind of entry
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Stager) fetchSource(ctx context.Context, m *cloudstage.Manifest) error {
	body, err := cloudstage.Get(ctx, s.Client, m.Source.URL)
	if err != nil {
		return err
	}
	defer body.Close()
	limit := m.Source.MaxBytes
	if limit == 0 {
		limit = cloudstage.DefaultMaxSourceBytes
	}
	// Spool to disk so the hash is checked before anything is unpacked.
	tmp, err := os.CreateTemp(s.Root, ".src-*.tar.zst")
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("packed source larger than %d bytes", limit)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != m.Source.SHA256 {
		return fmt.Errorf("source sha256 %s does not match manifest", got)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = cloudstage.UnpackTarZst(tmp, s.path(cloudstage.WorkDir), cloudstage.UnpackLimits{MaxTotalBytes: limit})
	return err
}

// Run is the main container: run the steps in order, upload each step's
// status, stop at the first failure, then pack and upload the outputs.
func (s *Stager) Run(ctx context.Context) int {
	f, err := os.Open(s.path(cloudstage.ManifestFile))
	if err != nil {
		s.logf("open manifest: %v", err)
		return exitStagerError
	}
	m, err := cloudstage.DecodeManifest(f)
	_ = f.Close()
	if err != nil {
		s.logf("%v", err)
		return exitStagerError
	}
	if m.Expired(s.Now()) {
		s.logf("start deadline %s has passed; running nothing", m.StartDeadline.UTC().Format(time.RFC3339))
		return 0
	}
	code := 0
	uploadFailed := false
	uctx, ucancel := s.uploadContext(ctx)
	defer func() { ucancel() }()
	for i, step := range m.Steps {
		// A task interrupted between two steps reports the next one as
		// interrupted without starting it, so the node learns why it did not run.
		st := s.runStep(ctx, m, i, step)
		// A fresh upload window for this step's status; the last one also covers
		// the outputs, so an interrupted task has one bound for both.
		ucancel()
		uctx, ucancel = s.uploadContext(ctx)
		if err := s.uploadJSON(uctx, step.StatusUpload, st); err != nil {
			s.logf("upload status of step %d: %v", i, err)
			uploadFailed = true
		}
		if st.ExitCode != 0 {
			code = st.ExitCode
			break
		}
	}
	if err := s.uploadOutputs(uctx, m); err != nil {
		s.logf("outputs: %v", err)
		uploadFailed = true
	}
	if code == 0 && uploadFailed {
		return exitStagerError
	}
	return code
}

// uploadContext returns the context of the uploads after a step. It does not
// end when ctx is cancelled (the task was told to stop) but UploadGrace after
// that, or UploadGrace after this call if ctx was already cancelled.
func (s *Stager) uploadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	uctx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		grace := orDefault(s.UploadGrace, defaultUploadGrace)
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			cancel(fmt.Errorf("the task was interrupted and its %s upload window has passed", grace))
		case <-uctx.Done():
		}
	})
	return uctx, func() {
		stop()
		cancel(context.Canceled)
	}
}

func (s *Stager) runStep(ctx context.Context, m *cloudstage.Manifest, i int, step cloudstage.Step) cloudstage.StepStatus {
	_, _ = fmt.Fprintln(s.Out, cloudstage.MarkerLine(m.Nonce, cloudstage.MarkerStart, i, 0))
	st := cloudstage.StepStatus{Index: i, Name: step.Name, StartedAt: s.Now().UTC()}
	cmd := exec.Command(step.Argv[0], step.Argv[1:]...)
	cmd.Dir = s.path(cloudstage.WorkDir)
	cmd.Env = stepEnv(m.Env, s.Root)
	cmd.Stdout = s.Out
	cmd.Stderr = s.Out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Bounds the wait for output still held open once the step has exited.
	cmd.WaitDelay = orDefault(s.killWait, 5*time.Second)
	stopGrace := orDefault(step.StopGrace(), orDefault(s.StopGrace, defaultStopGrace))
	timeoutGrace := min(stopGrace, orDefault(s.TimeoutGrace, defaultTimeoutGrace))

	end := runCommand(ctx, cmd, step.Timeout(), stopGrace, timeoutGrace)
	st.FinishedAt = s.Now().UTC()
	code, sigkilled := exitCode(end.err)
	switch end.why {
	case endedItself:
		st.ExitCode = code
		st.OOMHint = sigkilled
		if end.err != nil {
			st.Error = end.err.Error()
		}
	case endedByTimeout:
		st.ExitCode = exitTimeout
		st.TimedOut = true
		st.Error = fmt.Sprintf("step timed out after %s", step.Timeout())
		if end.killed {
			st.Error += fmt.Sprintf("; killed %s after SIGTERM", timeoutGrace)
		}
	case endedByInterrupt:
		st.Interrupted = true
		st.Signal = interruptSignal(ctx)
		// A step that saved its work and exited 0 still did not finish.
		if st.ExitCode = code; code == 0 {
			st.ExitCode = exitInterrupted
		}
		st.Error = "the task was interrupted"
		if st.Signal != "" {
			st.Error += " by " + st.Signal
		}
		switch {
		case !end.started:
			st.Error += " before the step started"
		case end.killed:
			st.Error += fmt.Sprintf("; the step was killed %s after SIGTERM", stopGrace)
		case end.err != nil:
			st.Error += "; the step ended with: " + end.err.Error()
		default:
			st.Error += "; the step exited cleanly"
		}
	}
	_, _ = fmt.Fprintln(s.Out, cloudstage.MarkerLine(m.Nonce, cloudstage.MarkerEnd, i, st.ExitCode))
	return st
}

// exitCode is the shell-style exit code of a finished command (128+signal for
// a signal), and whether it, or a child its shell reported, died of SIGKILL.
func exitCode(err error) (code int, sigkilled bool) {
	if err == nil {
		return 0, false
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return exitStagerError, false
	}
	code = ee.ExitCode()
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		code = 128 + int(ws.Signal())
	}
	if code <= 0 {
		return exitStagerError, false
	}
	return code, code == 128+int(syscall.SIGKILL)
}

// stepEnv is a small fixed base, the manifest's env, and the fixed paths.
func stepEnv(env map[string]string, root string) []string {
	out := []string{}
	for _, k := range []string{"PATH", "HOME", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return append(out,
		"NEXUS_WORKSPACE="+filepath.Join(root, cloudstage.WorkDir),
		"NEXUS_ARTIFACTS="+filepath.Join(root, cloudstage.ArtifactsDir),
	)
}

func (s *Stager) uploadOutputs(ctx context.Context, m *cloudstage.Manifest) error {
	files, skipped, err := cloudstage.SelectOutputs(s.path(cloudstage.WorkDir), s.path(cloudstage.ArtifactsDir),
		m.Artifacts.Globs, m.Artifacts.MaxFileBytes, m.Artifacts.MaxTotalBytes)
	if err != nil {
		return err
	}
	for _, name := range skipped {
		s.logf("output %s skipped (not a regular file or over a cap)", name)
	}
	outPath := s.path(".out.tar.zst")
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(outPath) }()
	index, err := cloudstage.PackTarZst(ctxWriter{ctx, f}, files)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := s.retry(ctx, func() error { return cloudstage.UploadFile(ctx, s.Client, m.Artifacts.Upload, outPath) }); err != nil {
		return fmt.Errorf("upload out.tar.zst: %w", err)
	}
	if err := s.uploadJSON(ctx, m.Artifacts.IndexUpload, cloudstage.OutIndex{Files: index, Skipped: skipped}); err != nil {
		return fmt.Errorf("upload out.json: %w", err)
	}
	return nil
}

func (s *Stager) uploadJSON(ctx context.Context, u cloudstage.Upload, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.retry(ctx, func() error { return cloudstage.UploadBytes(ctx, s.Client, u, data) })
}

// ctxWriter fails once ctx has ended, so packing large outputs cannot outlast
// the upload window of an interrupted task.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, context.Cause(c.ctx)
	}
	return c.w.Write(p)
}

// retry makes up to uploadAttempts attempts; a 4xx is not retried, nor is
// anything once ctx has ended.
func (s *Stager) retry(ctx context.Context, fn func() error) error {
	var err error
	for attempt := 0; attempt < uploadAttempts; attempt++ {
		if err = fn(); err == nil {
			return nil
		}
		var he *cloudstage.HTTPStatusError
		if errors.As(err, &he) && he.Status >= 400 && he.Status < 500 {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w (%w)", context.Cause(ctx), err)
		}
		if attempt+1 < uploadAttempts && s.Backoff > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w (%w)", context.Cause(ctx), err)
			case <-time.After(s.Backoff * time.Duration(attempt+1)):
			}
		}
	}
	return err
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
