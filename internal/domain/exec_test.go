// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestExecStreamOptionsValidate(t *testing.T) {
	cmd := []string{"x"}
	for name, c := range map[string]struct {
		opts ExecStreamOptions
		ok   bool
	}{
		"plain":          {ExecStreamOptions{Cmd: cmd}, true},
		"cwd and env":    {ExecStreamOptions{Cmd: cmd, Cwd: "/srv", Env: map[string]string{"A": "b=c", "E": ""}}, true},
		"no cmd":         {ExecStreamOptions{}, false},
		"NUL in cmd":     {ExecStreamOptions{Cmd: []string{"x", "a\x00"}}, false},
		"NUL in cwd":     {ExecStreamOptions{Cmd: cmd, Cwd: "/a\x00"}, false},
		"relative cwd":   {ExecStreamOptions{Cmd: cmd, Cwd: "a"}, false},
		"empty env key":  {ExecStreamOptions{Cmd: cmd, Env: map[string]string{"": "v"}}, false},
		"= in env key":   {ExecStreamOptions{Cmd: cmd, Env: map[string]string{"A=B": "v"}}, false},
		"NUL in env key": {ExecStreamOptions{Cmd: cmd, Env: map[string]string{"A\x00": "v"}}, false},
		"NUL in value":   {ExecStreamOptions{Cmd: cmd, Env: map[string]string{"A": "secret\x00"}}, false},
		"limits":         {ExecStreamOptions{Cmd: cmd, Timeout: 1, MaxInputBytes: 1, MaxOutputBytes: 1}, true},
		"timeout < 0":    {ExecStreamOptions{Cmd: cmd, Timeout: -1}, false},
		"input < 0":      {ExecStreamOptions{Cmd: cmd, MaxInputBytes: -1}, false},
		"output < 0":     {ExecStreamOptions{Cmd: cmd, MaxOutputBytes: -1}, false},
	} {
		err := c.opts.Validate()
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrValidation)) {
			t.Errorf("%s: err = %v, want ok %v", name, err, c.ok)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error repeats an env value: %v", name, err)
		}
	}
}

func TestParseExecLimits(t *testing.T) {
	def := ExecLimits{MaxInputBytes: 1 << 30, MaxOutputBytes: 1 << 30, MaxMessageBytes: 4 << 20}
	for raw, want := range map[string]ExecLimits{
		"":                                    def,
		"{}":                                  def,
		`{"max_output_bytes":7,"later":true}`: {MaxInputBytes: 1 << 30, MaxOutputBytes: 7, MaxMessageBytes: 4 << 20},
		// strings as in ProtoJSON, exact beyond 2^53
		`{"max_input_bytes":"9007199254740993"}`: {MaxInputBytes: 1<<53 + 1, MaxOutputBytes: 1 << 30, MaxMessageBytes: 4 << 20},
	} {
		if got, err := ParseExecLimits(json.RawMessage(raw)); err != nil || got != want {
			t.Errorf("%q = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	for _, raw := range []string{`{"max_input_bytes":0}`, `{"max_output_bytes":-1}`, `{"max_message_bytes":0}`, `{"max_input_bytes":"0"}`,
		`{"max_input_bytes":"x"}`, `{"max_input_bytes":""}`, `{"max_input_bytes":1.5}`, `[]`} {
		if _, err := ParseExecLimits(json.RawMessage(raw)); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", raw, err)
		}
	}
}

func TestLimitExecInput(t *testing.T) {
	for in, want := range map[string]error{"": nil, "abc": nil, "abcd": ErrExecInputLimitExceeded} {
		l := LimitExecInput(strings.NewReader(in), 3)
		got, err := io.ReadAll(l)
		if !errors.Is(err, want) || l.Exceeded() != (want != nil) || len(got) > 3 {
			t.Errorf("%q: read %q, %v, exceeded %v; want %v", in, got, err, l.Exceeded(), want)
		}
	}
}

func TestLimitExecOutput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	l := LimitExecOutput(5)
	if l.Writer(nil) != nil {
		t.Fatal("an unwanted stream must stay nil")
	}
	o, e := l.Writer(&stdout), l.Writer(&stderr)
	write := func(w io.Writer, s string) {
		t.Helper()
		if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("write %q = %d, %v", s, n, err)
		}
	}
	write(o, "abc")
	write(e, "de")
	if l.Truncated() {
		t.Fatal("output that just fits is not truncated")
	}
	write(e, "f")
	write(o, "g")
	if !l.Truncated() || stdout.String() != "abc" || stderr.String() != "de" {
		t.Fatalf("stdout %q stderr %q truncated %v", stdout.String(), stderr.String(), l.Truncated())
	}

	// both streams at once never let more than the cap through
	stdout.Reset()
	stderr.Reset()
	l = LimitExecOutput(1000)
	var wg sync.WaitGroup
	for _, w := range []io.Writer{l.Writer(&stdout), l.Writer(&stderr)} {
		wg.Go(func() {
			for range 300 {
				_, _ = w.Write([]byte("1234567"))
			}
		})
	}
	wg.Wait()
	if n := stdout.Len() + stderr.Len(); n != 1000 || !l.Truncated() {
		t.Fatalf("%d bytes got through, truncated %v; want 1000", n, l.Truncated())
	}
}
