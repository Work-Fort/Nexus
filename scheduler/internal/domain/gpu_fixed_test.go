package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// fixedDevice is device() with sclk and mclk fixed: the machine's driver does not let them be set.
func fixedDevice() domain.GPUDevice {
	dev := device()
	dev.Domains[0].Settable = false
	dev.Domains[1].Settable = false
	return dev
}

func TestFixedDomainsAreRefusedAsPins(t *testing.T) {
	dev := fixedDevice()
	cases := []struct {
		name    string
		setting domain.GPUClockSetting
		want    []string // the problems, in order; nil for none
	}{
		{"a pin of the settable fclk is accepted", domain.GPUClockSetting{Clocks: map[string][]int{"fclk": {1600}}}, nil},
		{"one fixed clock", domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {600}}},
			[]string{"sclk: not settable on this machine (settable: fclk)"}},
		{"two fixed clocks are reported in one message", domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {600}, "mclk": {1000}}},
			[]string{"mclk, sclk: not settable on this machine (settable: fclk)"}},
		{"a fixed clock with a settable one", domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {1000}, "fclk": {1600}}},
			[]string{"mclk: not settable on this machine (settable: fclk)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.setting.Check(dev)
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("problems %q, want %q", got, c.want)
			}
		})
	}
}

func TestFixedDomainsInAJobDocument(t *testing.T) {
	dev := fixedDevice()
	spec := domain.JobSpec{Steps: []domain.Step{{GPUClocks: &domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {600}, "mclk": {1000}}}}}}
	problems := spec.GPUCheck(dev)
	if len(problems) != 1 || !strings.HasPrefix(problems[0], "step 1 gpu_clocks.") || !strings.Contains(problems[0], "mclk, sclk: not settable on this machine (settable: fclk)") {
		t.Errorf("problems %q", problems)
	}
}

func TestVerifyIgnoresFixedClocks(t *testing.T) {
	dev := fixedDevice()
	// the fixed clock shows any value: nothing about it is checked
	set := domain.GPUClockSetting{Clocks: map[string][]int{"fclk": {1600}}}
	st := domain.GPUClockState{Level: "manual", Clocks: map[string]int{"sclk": 123, "fclk": 1600}}
	if err := set.Verify(dev, st); err != nil {
		t.Errorf("verify: %v", err)
	}
	// a restore to a manual baseline compares the settable clocks only
	base := domain.GPUClockState{Level: "manual", Clocks: map[string]int{"sclk": 1500, "mclk": 800, "fclk": 400}}
	now := domain.GPUClockState{Level: "manual", Clocks: map[string]int{"sclk": 600, "mclk": 800, "fclk": 400}}
	if err := domain.VerifyRestore(dev, base, now); err != nil {
		t.Errorf("restore with a different fixed clock: %v", err)
	}
	now.Clocks["fclk"] = 1000
	if err := domain.VerifyRestore(dev, base, now); !errors.Is(err, domain.ErrGPUClockMismatch) {
		t.Errorf("restore with a settable clock off: %v", err)
	}
}

func TestSettableAndFixedNames(t *testing.T) {
	dev := fixedDevice()
	if got := strings.Join(dev.FixedNames(), ","); got != "sclk,mclk" {
		t.Errorf("fixed %s", got)
	}
	if got := strings.Join(dev.SettableNames(), ","); got != "fclk" {
		t.Errorf("settable %s", got)
	}
	if got := strings.Join(device().FixedNames(), ","); got != "" {
		t.Errorf("a settable device has fixed %s", got)
	}
}
