// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrExecInputLimitExceeded means a command was killed because more was sent
// to its stdin than MaxInputBytes allows.
var ErrExecInputLimitExceeded = errors.New("exec input limit exceeded")

// ExecStreamOptions is one streamed command in a VM.
type ExecStreamOptions struct {
	Cmd []string
	// Cwd is the absolute working directory; empty keeps the container's.
	Cwd string
	// Env is laid over the container's environment.
	Env map[string]string
	// Stdin is copied to the command until EOF, which closes the command's
	// stdin while its output keeps flowing. A read error kills the command, so
	// that it never takes cut-off input for complete input. nil: no stdin.
	//
	// A Read still blocked when the command ends is not interrupted: the
	// caller ends it by closing its reader.
	Stdin io.Reader
	// Timeout kills the command after this long; 0: no timeout.
	Timeout time.Duration
	// MaxInputBytes and MaxOutputBytes (stdout and stderr together) cap the
	// streams. For a Runtime, 0 is unlimited; for the VM service, 0 is the
	// configured ExecLimits value.
	MaxInputBytes  int64
	MaxOutputBytes int64
}

// Validate checks the command, working directory, environment and limits, of
// which none may be negative. Its errors never repeat environment values, which may be secret.
func (o ExecStreamOptions) Validate() error {
	if len(o.Cmd) == 0 {
		return fmt.Errorf("cmd is required: %w", ErrValidation)
	}
	for i, arg := range o.Cmd {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("cmd[%d] contains a NUL byte: %w", i, ErrValidation)
		}
	}
	if strings.ContainsRune(o.Cwd, 0) {
		return fmt.Errorf("cwd contains a NUL byte: %w", ErrValidation)
	}
	if o.Cwd != "" && !path.IsAbs(o.Cwd) {
		return fmt.Errorf("cwd %q must be an absolute path: %w", o.Cwd, ErrValidation)
	}
	for k, v := range o.Env {
		if k == "" {
			return fmt.Errorf("env has an empty key: %w", ErrValidation)
		}
		if strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("env key %q contains '=' or a NUL byte: %w", k, ErrValidation)
		}
		if strings.ContainsRune(v, 0) {
			return fmt.Errorf("the value of env key %q contains a NUL byte: %w", k, ErrValidation)
		}
	}
	if o.Timeout < 0 {
		return fmt.Errorf("timeout must not be negative: %w", ErrValidation)
	}
	if o.MaxInputBytes < 0 {
		return fmt.Errorf("max_input_bytes must not be negative: %w", ErrValidation)
	}
	if o.MaxOutputBytes < 0 {
		return fmt.Errorf("max_output_bytes must not be negative: %w", ErrValidation)
	}
	return nil
}

// ExecStreamResult is how a streamed command ended.
type ExecStreamResult struct {
	ExitCode  int  // -1 when the command has no exit code of its own
	TimedOut  bool // killed because Timeout passed
	Truncated bool // output beyond MaxOutputBytes was dropped
}

// Default exec limits, used where the "exec" config section sets none.
const (
	DefaultExecMaxInputBytes   int64 = 1 << 30
	DefaultExecMaxOutputBytes  int64 = 1 << 30
	DefaultExecMaxMessageBytes int64 = 4 << 20
)

// ExecLimits is the "exec" config section: the caps on one streamed command.
type ExecLimits struct {
	MaxInputBytes   int64 `json:"max_input_bytes"`
	MaxOutputBytes  int64 `json:"max_output_bytes"`
	MaxMessageBytes int64 `json:"max_message_bytes"` // one message of a streaming connection
}

// MarshalJSON writes the limits as strings, the ProtoJSON form of the int64s
// of workfort.nexus.v1.ExecConfig: a JSON number is not exact beyond 2^53.
func (l ExecLimits) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MaxInputBytes   int64 `json:"max_input_bytes,string"`
		MaxOutputBytes  int64 `json:"max_output_bytes,string"`
		MaxMessageBytes int64 `json:"max_message_bytes,string"`
	}(l))
}

// UnmarshalJSON reads each limit from a string or a number. A limit that is
// absent keeps its value.
func (l *ExecLimits) UnmarshalJSON(raw []byte) error {
	var in struct { // json.Number takes both
		MaxInputBytes   *json.Number `json:"max_input_bytes"`
		MaxOutputBytes  *json.Number `json:"max_output_bytes"`
		MaxMessageBytes *json.Number `json:"max_message_bytes"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		in   *json.Number
		out  *int64
	}{
		{"max_input_bytes", in.MaxInputBytes, &l.MaxInputBytes},
		{"max_output_bytes", in.MaxOutputBytes, &l.MaxOutputBytes},
		{"max_message_bytes", in.MaxMessageBytes, &l.MaxMessageBytes},
	} {
		if f.in == nil {
			continue
		}
		v, err := f.in.Int64()
		if err != nil {
			return fmt.Errorf("%s must be a whole number of bytes", f.name)
		}
		*f.out = v
	}
	return nil
}

// DefaultExecLimits returns the limits used when none are configured.
func DefaultExecLimits() ExecLimits {
	return ExecLimits{
		MaxInputBytes:   DefaultExecMaxInputBytes,
		MaxOutputBytes:  DefaultExecMaxOutputBytes,
		MaxMessageBytes: DefaultExecMaxMessageBytes,
	}
}

// Validate checks that every limit is positive.
func (l ExecLimits) Validate() error {
	for _, f := range []struct {
		name string
		v    int64
	}{
		{"max_input_bytes", l.MaxInputBytes},
		{"max_output_bytes", l.MaxOutputBytes},
		{"max_message_bytes", l.MaxMessageBytes},
	} {
		if f.v <= 0 {
			return fmt.Errorf("exec.%s must be greater than 0: %w", f.name, ErrValidation)
		}
	}
	return nil
}

// ParseExecLimits decodes an "exec" config section. Limits it leaves out, and
// all of them for an empty section, get their defaults. Unknown keys are
// ignored, so a section written by a newer node stays readable.
func ParseExecLimits(raw json.RawMessage) (ExecLimits, error) {
	l := DefaultExecLimits()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &l); err != nil {
			return ExecLimits{}, fmt.Errorf("exec: %v: %w", err, ErrValidation)
		}
	}
	if err := l.Validate(); err != nil {
		return ExecLimits{}, err
	}
	return l, nil
}

// ExecInputLimiter passes a command's stdin through up to a number of bytes,
// then fails reads with ErrExecInputLimitExceeded.
type ExecInputLimiter struct {
	r        io.Reader
	left     int64
	exceeded atomic.Bool
}

// LimitExecInput limits r to limit bytes.
func LimitExecInput(r io.Reader, limit int64) *ExecInputLimiter {
	return &ExecInputLimiter{r: r, left: limit}
}

func (l *ExecInputLimiter) Read(p []byte) (int, error) {
	if l.exceeded.Load() {
		return 0, ErrExecInputLimitExceeded
	}
	n, err := l.r.Read(p)
	if int64(n) > l.left {
		n = int(l.left)
		l.left = 0
		l.exceeded.Store(true)
		return n, ErrExecInputLimitExceeded
	}
	l.left -= int64(n)
	return n, err
}

// Exceeded reports whether more than the limit was read.
func (l *ExecInputLimiter) Exceeded() bool { return l.exceeded.Load() }

// ExecOutputLimiter caps a command's stdout and stderr together. Bytes past
// the cap are accepted and dropped, so the command never blocks on a full pipe.
type ExecOutputLimiter struct {
	mu        sync.Mutex
	left      int64
	truncated bool
}

// LimitExecOutput allows limit bytes over all of the limiter's writers.
func LimitExecOutput(limit int64) *ExecOutputLimiter { return &ExecOutputLimiter{left: limit} }

// Writer returns w behind the shared cap; nil stays nil (stream not wanted).
func (l *ExecOutputLimiter) Writer(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	return &execOutputWriter{l: l, w: w}
}

// Truncated reports whether output was dropped.
func (l *ExecOutputLimiter) Truncated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncated
}

// take reserves up to n bytes of the cap and returns how many were left.
func (l *ExecOutputLimiter) take(n int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if int64(n) > l.left {
		n = int(l.left)
		l.truncated = true
	}
	l.left -= int64(n)
	return n
}

type execOutputWriter struct {
	l *ExecOutputLimiter
	w io.Writer
}

// Write writes outside the limiter's lock, so one stalled stream does not
// hold up the other.
func (w *execOutputWriter) Write(p []byte) (int, error) {
	if n := w.l.take(len(p)); n > 0 {
		if m, err := w.w.Write(p[:n]); err != nil {
			return m, err
		}
	}
	return len(p), nil
}
