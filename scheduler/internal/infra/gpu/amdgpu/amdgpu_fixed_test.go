package amdgpu_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nexus/internal/domain"
	"nexus/internal/infra/gpu/amdgpu"
)

// The fixed domains (the machine's fixed_domains): described as not settable, never written.

func TestDescribeMarksFixedDomains(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		fixed    []string
		settable string
	}{
		{"none fixed: every clock is settable", nil, "sclk,mclk,fclk,socclk"},
		{"sclk and mclk fixed", []string{"sclk", "mclk"}, "fclk,socclk"},
		{"a name the device does not have is ignored", []string{"gfx"}, "sclk,mclk,fclk,socclk"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRigWith(t, one, amdgpu.Config{Device: "", FixedDomains: c.fixed})
			dev, err := r.a.Describe(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(dev.SettableNames(), ","); got != c.settable {
				t.Errorf("settable %s, want %s", got, c.settable)
			}
			for _, name := range c.fixed {
				if dom, ok := dev.Domain(name); ok && dom.Settable {
					t.Errorf("%s is described as settable", name)
				}
			}
		})
	}
}

func TestApplyWritesNoMaskForAFixedDomain(t *testing.T) {
	ctx := context.Background()
	t.Run("a pin of fclk with sclk and mclk fixed: the fclk mask and the full socclk mask only", func(t *testing.T) {
		r := newRigWith(t, one, amdgpu.Config{FixedDomains: []string{"sclk", "mclk"}})
		if err := r.a.Apply(ctx, domain.GPUClockSetting{Clocks: map[string][]int{"fclk": {1600}}}); err != nil {
			t.Fatal(err)
		}
		want := "set power_dpm_force_performance_level manual|set pp_dpm_fclk 2|set pp_dpm_socclk 0 1 2"
		if got := strings.Join(r.helperCalls(t), "|"); got != want {
			t.Errorf("%s\nwant %s", got, want)
		}
	})
	t.Run("a pin of a fixed clock is refused and nothing is written", func(t *testing.T) {
		r := newRigWith(t, one, amdgpu.Config{FixedDomains: []string{"sclk"}})
		err := r.a.Apply(ctx, domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {600}}})
		if !errors.Is(err, domain.ErrGPUApply) {
			t.Errorf("err = %v", err)
		}
		if got := r.helperCalls(t); len(got) != 0 {
			t.Errorf("the helper was called: %v", got)
		}
	})
}

func TestRestoreDoesNotPinAFixedClock(t *testing.T) {
	r := newRigWith(t, one, amdgpu.Config{FixedDomains: []string{"sclk", "mclk"}})
	base := domain.GPUClockState{Level: "manual", Clocks: map[string]int{"sclk": 1500, "mclk": 800, "fclk": 400, "socclk": 600}}
	if err := r.a.Restore(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	want := "set power_dpm_force_performance_level manual|set pp_dpm_fclk 0|set pp_dpm_socclk 0"
	if got := strings.Join(r.helperCalls(t), "|"); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

// The helper's restore writes every clock; when the driver refuses one, the helper exits non-zero
// and the adapter says so with the exit status. Whether the baseline is in place is the service's
// read-back to judge (a refused write does not always leave the device off the baseline).
func TestRestoreRefusedWriteIsAnError(t *testing.T) {
	r := newRigWith(t, one, amdgpu.Config{FixedDomains: []string{"sclk", "mclk"}})
	must(t, os.WriteFile(filepath.Join(r.dir, "fail"), nil, 0o600))
	err := r.a.Restore(context.Background(), domain.GPUClockState{Level: "auto"})
	if !errors.Is(err, domain.ErrGPUApply) || !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("err = %v, want an ErrGPUApply naming the exit status", err)
	}
	if st, rerr := r.a.Read(context.Background()); rerr != nil || st.Level != "auto" {
		t.Errorf("the level after the refused restore: %+v %v", st, rerr)
	}
}

// A refused mask names its clock, so the failure says where the writes stopped.
func TestApplyNamesTheRefusedClock(t *testing.T) {
	r := newRigWith(t, one, amdgpu.Config{})
	// the stand-in helper refuses only the mclk mask (exit 1, as a refused write would)
	script := "#!/usr/bin/env bash\necho \"$*\" >> \"" + r.calls + "\"\n[[ \"$*\" != *pp_dpm_mclk* ]]\n"
	must(t, os.WriteFile(filepath.Join(r.dir, "helper"), []byte(script), 0o755))
	err := r.a.Apply(context.Background(), domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {800}}})
	if !errors.Is(err, domain.ErrGPUApply) || !strings.HasPrefix(err.Error(), "mclk: ") {
		t.Errorf("err = %v, want an ErrGPUApply that names mclk", err)
	}
}

// With fixed domains the helper's restore is told to skip them, by the helper's own names in a
// stable order, whatever order the config lists them in; with none, there is no flag.
func TestRestorePassesFixedDomainsAsSkip(t *testing.T) {
	cases := []struct {
		name  string
		fixed []string
		want  string
	}{
		{"none", nil, "restore"},
		{"an empty list", []string{}, "restore"},
		{"sclk and mclk", []string{"sclk", "mclk"}, "restore --skip sclk,mclk"},
		{"another order, a repeat", []string{"socclk", "mclk", "socclk"}, "restore --skip mclk,socclk"},
		{"a name that is not a clock is dropped", []string{"gfx", "sclk"}, "restore --skip sclk"},
		{"only unknown names", []string{"gfx"}, "restore"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRigWith(t, one, amdgpu.Config{FixedDomains: c.fixed})
			// the automatic baseline, and an apply of auto, both use the helper's restore
			if err := r.a.Restore(context.Background(), domain.GPUClockState{Level: "auto"}); err != nil {
				t.Fatal(err)
			}
			if err := r.a.Apply(context.Background(), domain.GPUClockSetting{Level: "auto"}); err != nil {
				t.Fatal(err)
			}
			got := r.helperCalls(t)
			if len(got) != 2 || got[0] != c.want || got[1] != c.want {
				t.Errorf("helper calls %v, want two of %q", got, c.want)
			}
		})
	}
}

// The old helper refuses --skip with exit 2: the restore is run once more without it.
func TestRestoreFallsBackWhenTheHelperIsOld(t *testing.T) {
	r := newRigWith(t, one, amdgpu.Config{FixedDomains: []string{"sclk", "mclk"}})
	script := "#!/usr/bin/env bash\necho \"$*\" >> \"" + r.calls + "\"\n[[ \"$*\" != *--skip* ]] || exit 2\n"
	must(t, os.WriteFile(filepath.Join(r.dir, "helper"), []byte(script), 0o755))
	if err := r.a.Restore(context.Background(), domain.GPUClockState{Level: "auto"}); err != nil {
		t.Fatal(err)
	}
	want := "restore --skip sclk,mclk|restore"
	if got := strings.Join(r.helperCalls(t), "|"); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

// Only exit 2 retries: another failure is reported as it was, with no second call; and a retry
// that fails is reported too.
func TestRestoreFallbackOnlyForExitTwo(t *testing.T) {
	for _, c := range []struct {
		name, script, want string
	}{
		{"exit 3 is not retried", "exit 3", "restore --skip sclk"},
		{"exit 1 is not retried", "exit 1", "restore --skip sclk"},
		{"a retry that fails is an error", "exit 2", "restore --skip sclk|restore"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRigWith(t, one, amdgpu.Config{FixedDomains: []string{"sclk"}})
			must(t, os.WriteFile(filepath.Join(r.dir, "helper"), []byte("#!/usr/bin/env bash\necho \"$*\" >> \""+r.calls+"\"\n"+c.script+"\n"), 0o755))
			err := r.a.Restore(context.Background(), domain.GPUClockState{Level: "auto"})
			if !errors.Is(err, domain.ErrGPUApply) {
				t.Errorf("err = %v", err)
			}
			if got := strings.Join(r.helperCalls(t), "|"); got != c.want {
				t.Errorf("%s\nwant %s", got, c.want)
			}
		})
	}
}
