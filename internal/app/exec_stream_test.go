// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

type execStreamFunc = func(context.Context, domain.ExecStreamOptions, io.Writer, io.Writer) (domain.ExecStreamResult, error)

// execService has a running VM "box", a stopped VM "off", and small limits.
func execService(t *testing.T, run execStreamFunc) *app.VMService {
	t.Helper()
	rt := newMockRuntime()
	rt.execStream = run
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{})
	for _, name := range []string{"box", "off"} {
		if _, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: name, Image: "alpine:latest", Runtime: "runc"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.StartVM(context.Background(), "box"); err != nil {
		t.Fatal(err)
	}
	svc.SetExecLimitsProvider(func(context.Context) (domain.ExecLimits, error) {
		return domain.ExecLimits{MaxInputBytes: 10, MaxOutputBytes: 10, MaxMessageBytes: 10}, nil
	})
	return svc
}

func TestExecStreamVMWithOptionsRefuses(t *testing.T) {
	svc := execService(t, func(context.Context, domain.ExecStreamOptions, io.Writer, io.Writer) (domain.ExecStreamResult, error) {
		t.Error("a refused exec reached the runtime")
		return domain.ExecStreamResult{}, nil
	})
	cmd := []string{"x"}
	for name, c := range map[string]struct {
		ref  string
		opts domain.ExecStreamOptions
		want error
	}{
		"no cmd":          {"box", domain.ExecStreamOptions{}, domain.ErrValidation},
		"bad cwd":         {"box", domain.ExecStreamOptions{Cmd: cmd, Cwd: "/\x00"}, domain.ErrValidation},
		"bad env":         {"box", domain.ExecStreamOptions{Cmd: cmd, Env: map[string]string{"A=": ""}}, domain.ErrValidation},
		"output over cap": {"box", domain.ExecStreamOptions{Cmd: cmd, MaxOutputBytes: 11}, domain.ErrValidation},
		"input over cap":  {"box", domain.ExecStreamOptions{Cmd: cmd, MaxInputBytes: 11}, domain.ErrValidation},
		"stopped":         {"off", domain.ExecStreamOptions{Cmd: cmd}, domain.ErrInvalidState},
		"unknown":         {"nope", domain.ExecStreamOptions{Cmd: cmd}, domain.ErrNotFound},
	} {
		if _, err := svc.ExecStreamVMWithOptions(context.Background(), c.ref, c.opts, io.Discard, io.Discard); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

func TestExecStreamVMWithOptionsOutputCap(t *testing.T) {
	svc := execService(t, func(_ context.Context, _ domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
		for _, w := range []io.Writer{stdout, stderr, stdout} {
			if n, err := w.Write([]byte("123456")); n != 6 || err != nil {
				t.Errorf("write = %d, %v: the command would stall", n, err)
			}
		}
		return domain.ExecStreamResult{ExitCode: 3}, nil
	})
	for _, c := range []struct{ requested, want int64 }{{0, 10}, {10, 10}, {7, 7}} {
		var stdout, stderr bytes.Buffer
		res, err := svc.ExecStreamVMWithOptions(context.Background(), "box",
			domain.ExecStreamOptions{Cmd: []string{"x"}, MaxOutputBytes: c.requested}, &stdout, &stderr)
		if err != nil || res != (domain.ExecStreamResult{ExitCode: 3, Truncated: true}) {
			t.Errorf("cap %d: %+v, %v", c.requested, res, err)
		}
		if n := int64(stdout.Len() + stderr.Len()); n != c.want {
			t.Errorf("cap %d: %d bytes got through, want %d", c.requested, n, c.want)
		}
	}
}

func TestExecStreamVMWithOptionsInputCap(t *testing.T) {
	var got []byte
	svc := execService(t, func(ctx context.Context, opts domain.ExecStreamOptions, _, _ io.Writer) (domain.ExecStreamResult, error) {
		var err error
		if got, err = io.ReadAll(opts.Stdin); err == nil {
			return domain.ExecStreamResult{}, nil
		}
		select {
		case <-ctx.Done(): // killed, as the real runtime does
			return domain.ExecStreamResult{ExitCode: -1}, ctx.Err()
		case <-time.After(5 * time.Second):
			t.Error("the exec's context did not end at the input limit")
			return domain.ExecStreamResult{}, nil
		}
	})
	run := func(in string, limit int64) error {
		_, err := svc.ExecStreamVMWithOptions(context.Background(), "box",
			domain.ExecStreamOptions{Cmd: []string{"x"}, Stdin: strings.NewReader(in), MaxInputBytes: limit}, io.Discard, io.Discard)
		return err
	}
	if err := run("0123456789", 0); err != nil || string(got) != "0123456789" {
		t.Errorf("input at the limit: %q, %v", got, err)
	}
	if err := run("0123456789a", 0); !errors.Is(err, domain.ErrExecInputLimitExceeded) || errors.Is(err, domain.ErrExecFailed) {
		t.Errorf("input over the configured limit: %v", err)
	}
	if err := run("0123", 3); !errors.Is(err, domain.ErrExecInputLimitExceeded) {
		t.Errorf("input over the caller's lower limit: %v", err)
	}
}

func TestExecStreamVMWithOptionsPassesOptionsAndOutcome(t *testing.T) {
	var got domain.ExecStreamOptions
	answer, answerErr := domain.ExecStreamResult{ExitCode: -1, TimedOut: true}, error(nil)
	svc := execService(t, func(_ context.Context, opts domain.ExecStreamOptions, _, _ io.Writer) (domain.ExecStreamResult, error) {
		got = opts
		return answer, answerErr
	})
	opts := domain.ExecStreamOptions{Cmd: []string{"x"}, Cwd: "/srv", Env: map[string]string{"A": "b"}, Timeout: time.Minute}
	res, err := svc.ExecStreamVMWithOptions(context.Background(), "box", opts, io.Discard, io.Discard)
	if err != nil || res != answer {
		t.Fatalf("timeout: %+v, %v", res, err)
	}
	if got.Cwd != "/srv" || got.Env["A"] != "b" || got.Timeout != time.Minute || got.Stdin != nil {
		t.Fatalf("runtime got %+v", got)
	}
	answer, answerErr = domain.ExecStreamResult{ExitCode: -1}, context.Canceled
	if res, err := svc.ExecStreamVMWithOptions(context.Background(), "box", opts, io.Discard, io.Discard); !errors.Is(err, context.Canceled) ||
		!errors.Is(err, domain.ErrExecFailed) || res.TimedOut {
		t.Fatalf("cancel: %+v, %v", res, err)
	}
}

func TestExecLimitsProvider(t *testing.T) {
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})
	if l, err := svc.ExecLimits(context.Background()); err != nil || l != domain.DefaultExecLimits() {
		t.Fatalf("without a provider: %+v, %v", l, err)
	}
	svc = execService(t, nil)
	broken := errors.New("store closed")
	svc.SetExecLimitsProvider(func(context.Context) (domain.ExecLimits, error) { return domain.ExecLimits{}, broken })
	if _, err := svc.ExecStreamVMWithOptions(context.Background(), "box", domain.ExecStreamOptions{Cmd: []string{"x"}}, io.Discard, io.Discard); !errors.Is(err, broken) {
		t.Fatalf("unreadable limits must fail the exec, got %v", err)
	}
}
