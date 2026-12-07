package fake_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/fake"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/none"
)

var doms = []domain.GPUDomain{{Name: "gfx", MHz: []int{210, 900, 1410}}, {Name: "mem", MHz: []int{400, 800}}}

func TestFakeDevice(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a := fake.New(dir)
	if _, err := a.Describe(ctx); !errors.Is(err, domain.ErrGPUUnavailable) {
		t.Errorf("no device: %v", err)
	}
	if err := fake.Set(dir, "auto", doms); err != nil {
		t.Fatal(err)
	}
	dev, err := a.Describe(ctx)
	if err != nil || len(dev.Domains) != 2 || dev.PinLevel != "manual" {
		t.Fatalf("%+v %v", dev, err)
	}
	// pinning: a pinned domain runs at the lowest clock asked for, a free one at its lowest level
	set := domain.GPUClockSetting{Level: "manual", Clocks: map[string][]int{"gfx": {900, 1410}}}
	if err := a.Apply(ctx, set); err != nil {
		t.Fatal(err)
	}
	st, _ := a.Read(ctx)
	if st.Level != "manual" || st.Clocks["gfx"] != 900 || st.Clocks["mem"] != 400 {
		t.Errorf("%+v", st)
	}
	if err := set.Verify(dev, st); err != nil {
		t.Errorf("verify: %v", err)
	}
	if err := a.Restore(ctx, domain.GPUClockState{Level: "auto"}); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.Read(ctx); st.Level != "auto" || st.Clocks["gfx"] != 210 {
		t.Errorf("after restore %+v", st)
	}
	if got := fake.Calls(dir); len(got) != 2 || got[0] != "apply manual gfx=900" || got[1] != "restore auto" {
		t.Errorf("calls %v", got)
	}
	// failures and clocks that do not follow
	must(t, os.WriteFile(filepath.Join(dir, "fail"), []byte("apply manual\n"), 0o600))
	if err := a.Apply(ctx, set); !errors.Is(err, domain.ErrGPUApply) {
		t.Errorf("injected failure: %v", err)
	}
	must(t, os.Remove(filepath.Join(dir, "fail")))
	must(t, os.WriteFile(filepath.Join(dir, "ignore"), nil, 0o600))
	_ = a.Apply(ctx, set)
	if st, _ := a.Read(ctx); st.Level != "auto" {
		t.Errorf("an ignored apply changed the device: %+v", st)
	}
	must(t, os.WriteFile(filepath.Join(dir, "unavailable"), []byte("helper_missing\n"), 0o600))
	var u *domain.GPUUnavailable
	if _, err := a.Describe(ctx); !errors.As(err, &u) || u.Reason != "helper_missing" {
		t.Errorf("unavailable: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestNoneHasNoDevice(t *testing.T) {
	ctx := context.Background()
	var a domain.GPUClocker = none.Adapter{}
	if _, err := a.Describe(ctx); !errors.Is(err, domain.ErrGPUUnavailable) {
		t.Error(err)
	}
	if _, err := a.Read(ctx); !errors.Is(err, domain.ErrGPUUnavailable) {
		t.Error(err)
	}
	if err := a.Apply(ctx, domain.GPUClockSetting{}); !errors.Is(err, domain.ErrGPUUnavailable) {
		t.Error(err)
	}
	if err := a.Restore(ctx, domain.GPUClockState{}); !errors.Is(err, domain.ErrGPUUnavailable) {
		t.Error(err)
	}
}
