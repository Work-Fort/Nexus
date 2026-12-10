// SPDX-License-Identifier: Apache-2.0
package external_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/external"
)

type bashExec struct{}

func (bashExec) Exec(ctx context.Context, script string) (string, error) {
	out, err := exec.CommandContext(ctx, "bash", "-c", script).Output()
	return string(out), err
}

type helperRig struct {
	dir     string
	helper  string
	sudo    string
	calls   string
	sudoLog string
}

func newRig(t *testing.T) helperRig {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls.log")
	sudoLog := filepath.Join(dir, "sudo.log")
	helper := filepath.Join(dir, "gpu-helper")
	sudo := filepath.Join(dir, "fakesudo")

	helperScript := `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "` + calls + `"
verb="$1"
shift
case "$verb" in
  describe)
    if [ -f "` + dir + `/unavail" ]; then
      cat "` + dir + `/unavail"
      exit 2
    fi
    if [ -f "` + dir + `/badjson" ]; then
      echo "{not-json"
      exit 0
    fi
    cat <<'EOF'
{"id":"gpu-0","domains":[{"name":"sclk","mhz":[600,1500],"settable":true},{"name":"mclk","mhz":[400,1000],"settable":true},{"name":"fclk","mhz":[800,1600],"settable":true}],"levels":["auto","manual","high"],"pin_level":"manual"}
EOF
    ;;
  read)
    if [ -f "` + dir + `/unavail" ]; then
      cat "` + dir + `/unavail"
      exit 2
    fi
    if [ -f "` + dir + `/badjson" ]; then
      echo "{not-json"
      exit 0
    fi
    echo '{"level":"manual","clocks":{"sclk":600,"mclk":1000,"fclk":1600}}'
    ;;
  apply|restore)
    [ ! -f "` + dir + `/fail" ]
    ;;
  *)
    exit 2
    ;;
esac
`
	sudoScript := `#!/usr/bin/env bash
[ ! -f "` + dir + `/deny" ] || exit 1
echo "$*" >> "` + sudoLog + `"
[ "${1:-}" = "-n" ] && shift
if [ "${1:-}" = "-l" ]; then exit 0; fi
exec "$@"
`
	if err := os.WriteFile(helper, []byte(helperScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sudo, []byte(sudoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return helperRig{dir: dir, helper: helper, sudo: sudo, calls: calls, sudoLog: sudoLog}
}

func readLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func TestExternalDescribeReadApplyRestore(t *testing.T) {
	r := newRig(t)
	a := external.New(bashExec{}, external.Config{
		Helper:       r.helper,
		Device:       "gpu-0",
		Sudo:         r.sudo,
		FixedDomains: []string{"sclk"},
	})
	ctx := context.Background()

	dev, err := a.Describe(ctx)
	if err != nil {
		t.Fatalf("Describe: %v", err)
	}
	if dev.ID != "gpu-0" || dev.PinLevel != "manual" || len(dev.Domains) != 3 {
		t.Fatalf("Describe got %+v", dev)
	}
	// FixedDomains forces Settable=false even if helper returned true
	if sclk, ok := dev.Domain("sclk"); !ok || sclk.Settable {
		t.Fatalf("sclk should be non-settable, got %+v", sclk)
	}

	st, err := a.Read(ctx)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st.Level != "manual" || st.Clocks["mclk"] != 1000 {
		t.Fatalf("Read got %+v", st)
	}

	// Describe and Read never invoke sudo for the verbs themselves; only Describe checked -n -l once
	if sudoCalls := readLines(r.sudoLog); len(sudoCalls) != 1 || !strings.HasPrefix(sudoCalls[0], "-n -l ") {
		t.Fatalf("sudo calls after Describe+Read = %v, want only -n -l check", sudoCalls)
	}

	if err := a.Apply(ctx, domain.GPUClockSetting{
		Level:  "manual",
		Clocks: map[string][]int{"mclk": {1000}, "fclk": {800, 1600}},
	}); err != nil {
		t.Fatalf("Apply pinned: %v", err)
	}

	// Restore filters out fixed domain "sclk" and sorts remaining clocks
	if err := a.Restore(ctx, domain.GPUClockState{
		Level:  "manual",
		Clocks: map[string]int{"sclk": 600, "mclk": 1000, "fclk": 800},
	}); err != nil {
		t.Fatalf("Restore manual: %v", err)
	}

	if err := a.Apply(ctx, domain.GPUClockSetting{}); err != nil {
		t.Fatalf("Apply default auto: %v", err)
	}

	wantCalls := []string{
		"describe --device gpu-0 --fixed sclk",
		"read --device gpu-0 --fixed sclk",
		"apply --device gpu-0 --fixed sclk --level manual --clock fclk=800,1600 --clock mclk=1000",
		"restore --device gpu-0 --fixed sclk --level manual --clock fclk=800 --clock mclk=1000",
		"apply --device gpu-0 --fixed sclk --level auto",
	}
	if got := readLines(r.calls); !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("calls:\ngot:  %q\nwant: %q", got, wantCalls)
	}

	// Pinning a fixed domain is rejected before running helper
	if err := a.Apply(ctx, domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {600}}}); !errors.Is(err, domain.ErrGPUApply) {
		t.Fatalf("pin fixed err = %v, want ErrGPUApply", err)
	}
}

func TestExternalSudoNone(t *testing.T) {
	r := newRig(t)
	a := external.New(bashExec{}, external.Config{
		Helper: r.helper,
		Sudo:   "none",
	})
	ctx := context.Background()
	if _, err := a.Describe(ctx); err != nil {
		t.Fatalf("Describe: %v", err)
	}
	if err := a.Apply(ctx, domain.GPUClockSetting{Level: "high"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := a.Restore(ctx, domain.GPUClockState{Level: "auto"}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if sudoCalls := readLines(r.sudoLog); len(sudoCalls) != 0 {
		t.Fatalf("sudo=none invoked sudo: %v", sudoCalls)
	}
}

func TestExternalUnavailableAndErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("helper missing", func(t *testing.T) {
		r := newRig(t)
		a := external.New(bashExec{}, external.Config{Helper: filepath.Join(r.dir, "missing"), Sudo: r.sudo})
		for _, fn := range []func() error{
			func() error { _, err := a.Describe(ctx); return err },
			func() error { _, err := a.Read(ctx); return err },
		} {
			err := fn()
			var u *domain.GPUUnavailable
			if !errors.As(err, &u) || u.Reason != "helper_missing" {
				t.Fatalf("err = %v, want helper_missing", err)
			}
		}
	})

	t.Run("sudo denied", func(t *testing.T) {
		r := newRig(t)
		if err := os.WriteFile(filepath.Join(r.dir, "deny"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		a := external.New(bashExec{}, external.Config{Helper: r.helper, Sudo: r.sudo})
		_, err := a.Describe(ctx)
		var u *domain.GPUUnavailable
		if !errors.As(err, &u) || u.Reason != "sudo_denied" {
			t.Fatalf("err = %v, want sudo_denied", err)
		}
	})

	for _, reason := range []string{"no_device", "several_devices", "device_not_supported"} {
		t.Run(reason, func(t *testing.T) {
			r := newRig(t)
			if err := os.WriteFile(filepath.Join(r.dir, "unavail"), []byte(`{"unavailable":"`+reason+`"}`), 0o644); err != nil {
				t.Fatal(err)
			}
			a := external.New(bashExec{}, external.Config{Helper: r.helper, Sudo: "none"})
			for _, fn := range []func() error{
				func() error { _, err := a.Describe(ctx); return err },
				func() error { _, err := a.Read(ctx); return err },
			} {
				err := fn()
				var u *domain.GPUUnavailable
				if !errors.As(err, &u) || u.Reason != reason {
					t.Fatalf("err = %v, want %q", err, reason)
				}
			}
		})
	}

	t.Run("malformed json is unreadable", func(t *testing.T) {
		r := newRig(t)
		if err := os.WriteFile(filepath.Join(r.dir, "badjson"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		a := external.New(bashExec{}, external.Config{Helper: r.helper, Sudo: "none"})
		for _, fn := range []func() error{
			func() error { _, err := a.Describe(ctx); return err },
			func() error { _, err := a.Read(ctx); return err },
		} {
			err := fn()
			var u *domain.GPUUnavailable
			if !errors.As(err, &u) || u.Reason != "unreadable" {
				t.Fatalf("err = %v, want unreadable", err)
			}
		}
	})

	t.Run("helper apply failure returns ErrGPUApply", func(t *testing.T) {
		r := newRig(t)
		if err := os.WriteFile(filepath.Join(r.dir, "fail"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		a := external.New(bashExec{}, external.Config{Helper: r.helper, Sudo: "none"})
		if err := a.Apply(ctx, domain.GPUClockSetting{Level: "high"}); !errors.Is(err, domain.ErrGPUApply) {
			t.Fatalf("err = %v, want ErrGPUApply", err)
		}
	})

	t.Run("invalid inputs rejected before exec", func(t *testing.T) {
		r := newRig(t)
		aBadHelper := external.New(bashExec{}, external.Config{Helper: "relative/path", Sudo: "none"})
		if _, err := aBadHelper.Describe(ctx); !errors.Is(err, domain.ErrGPUUnavailable) {
			t.Fatalf("bad helper = %v, want ErrGPUUnavailable", err)
		}

		aBadDev := external.New(bashExec{}, external.Config{Helper: r.helper, Device: "bad device;id", Sudo: "none"})
		if _, err := aBadDev.Describe(ctx); !errors.Is(err, domain.ErrGPUUnavailable) {
			t.Fatalf("bad device = %v, want ErrGPUUnavailable", err)
		}

		aBadArg := external.New(bashExec{}, external.Config{Helper: r.helper, Sudo: "none"})
		if err := aBadArg.Apply(ctx, domain.GPUClockSetting{Level: "bad;level"}); !errors.Is(err, domain.ErrGPUApply) {
			t.Fatalf("bad level = %v, want ErrGPUApply", err)
		}
		if err := aBadArg.Apply(ctx, domain.GPUClockSetting{Clocks: map[string][]int{"BadDomain": {100}}}); !errors.Is(err, domain.ErrGPUApply) {
			t.Fatalf("bad domain = %v, want ErrGPUApply", err)
		}
		if lines := readLines(r.calls); len(lines) != 0 {
			t.Fatalf("expected zero helper calls, got %v", lines)
		}
	})
}
