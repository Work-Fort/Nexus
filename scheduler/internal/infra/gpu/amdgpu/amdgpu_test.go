package amdgpu_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/amdgpu"
)

// bash runs a script locally: the machine's command channel of a test.
type bash struct{}

func (bash) Exec(ctx context.Context, script string) (string, error) {
	out, err := exec.CommandContext(ctx, "bash", "-c", script).Output()
	return string(out), err
}

// generic fixture levels, not any real device's table
var tables = map[string]string{
	"pp_dpm_sclk":   "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n",
	"pp_dpm_mclk":   "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n",
	"pp_dpm_fclk":   "0: 400Mhz *\n1: 1000Mhz\n2: 1600Mhz\n",
	"pp_dpm_socclk": "0: 600Mhz *\n1: 900Mhz\n2: 1200Mhz\n",
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// sysfs is a fake /sys with the given devices (address -> driver name), each with the clock
// files and a card entry in /class/drm.
func newSysfs(t *testing.T, devices map[string]string) string {
	t.Helper()
	// a plain path: the adapter only accepts letters, digits and . _ - / in the sysfs root
	root, err := os.MkdirTemp("", "sysfs")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	card := 0
	for addr, drv := range devices {
		dev := filepath.Join(root, "bus", "pci", "devices", addr)
		must(t, os.MkdirAll(dev, 0o755))
		must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", drv), 0o755))
		must(t, os.Symlink(filepath.Join(root, "bus", "pci", "drivers", drv), filepath.Join(dev, "driver")))
		must(t, os.WriteFile(filepath.Join(dev, "power_dpm_force_performance_level"), []byte("auto\n"), 0o644))
		for f, text := range tables {
			must(t, os.WriteFile(filepath.Join(dev, f), []byte(text), 0o644))
		}
		c := filepath.Join(root, "class", "drm", "card"+string(rune('0'+card)))
		must(t, os.MkdirAll(c, 0o755))
		must(t, os.Symlink(dev, filepath.Join(c, "device")))
		card++
	}
	// a connector entry, which has no device directory
	must(t, os.MkdirAll(filepath.Join(root, "class", "drm", "card0-DP-1"), 0o755))
	return root
}

// rig is the adapter over a fake sysfs, with a stand-in sudo and helper that record what they
// are asked to do in calls.log. Files named fail and deny in dir make the helper fail and
// sudo refuse.
type rig struct {
	a     *amdgpu.Adapter
	calls string
	dir   string
	root  string
}

func newRig(t *testing.T, devices map[string]string, device string) rig {
	t.Helper()
	return newRigWith(t, devices, amdgpu.Config{Device: device})
}

// newRigWith is newRig with the adapter's whole config (the helper, sudo and sysfs are the stand-ins).
func newRigWith(t *testing.T, devices map[string]string, cfg amdgpu.Config) rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "helper")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	calls := filepath.Join(dir, "calls.log")
	helper := filepath.Join(dir, "helper")
	must(t, os.WriteFile(helper, []byte("#!/usr/bin/env bash\necho \"$*\" >> \""+calls+"\"\n[ ! -e \""+dir+"/fail\" ]\n"), 0o755))
	sudo := filepath.Join(dir, "fakesudo")
	must(t, os.WriteFile(sudo, []byte("#!/usr/bin/env bash\n[ ! -e \""+dir+"/deny\" ] || exit 1\n[ \"$1\" = -n ] && shift\nif [ \"$1\" = -l ]; then exit 0; fi\nexec \"$@\"\n"), 0o755))
	root := newSysfs(t, devices)
	cfg.Helper, cfg.Sudo, cfg.SysRoot = helper, sudo, root
	return rig{a: amdgpu.New(bash{}, cfg), calls: calls, dir: dir, root: root}
}

func (r rig) helperCalls(t *testing.T) []string {
	t.Helper()
	b, _ := os.ReadFile(r.calls)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			// "set 0000:03:00.0 file value" -> "set file value": the address is checked on its own
			f := strings.Fields(l)
			out = append(out, strings.Join(append(f[:1:1], f[2:]...), " "))
		}
	}
	return out
}

func reason(err error) string {
	var u *domain.GPUUnavailable
	if errors.As(err, &u) {
		return u.Reason
	}
	if err == nil {
		return "none"
	}
	return "other: " + err.Error()
}

var one = map[string]string{"0000:03:00.0": "amdgpu", "0000:00:1f.3": "snd_hda_intel"}

func TestDescribeFindsTheOneDevice(t *testing.T) {
	ctx := context.Background()
	two := map[string]string{"0000:03:00.0": "amdgpu", "0000:44:00.0": "amdgpu"}
	cases := []struct {
		name    string
		devices map[string]string
		device  string
		id      string
		reason  string
	}{
		{"the one amdgpu device", one, "", "0000:03:00.0", ""},
		{"none", map[string]string{"0000:00:1f.3": "snd_hda_intel"}, "", "", "no_device"},
		{"two, none named", two, "", "", "several_devices"},
		{"two, one named", two, "0000:44:00.0", "0000:44:00.0", ""},
		{"named, not amdgpu", one, "0000:00:1f.3", "", "device_not_supported"},
		{"named, bad address", two, "0000:03:00", "", "bad_device"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dev, err := newRig(t, c.devices, c.device).a.Describe(ctx)
			if c.reason != "" {
				if reason(err) != c.reason || !errors.Is(err, domain.ErrGPUUnavailable) {
					t.Errorf("err = %v, want reason %s", err, c.reason)
				}
				return
			}
			if err != nil || dev.ID != c.id {
				t.Errorf("device %q %v, want %q", dev.ID, err, c.id)
			}
		})
	}
}

func TestDescribeListsDomainsLevelsAndPinLevel(t *testing.T) {
	r := newRig(t, one, "")
	dev, err := r.a.Describe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(dev.DomainNames(), ","); got != "sclk,mclk,fclk,socclk" {
		t.Errorf("domains %s", got)
	}
	if m, _ := dev.Domain("fclk"); m.Offered() != "400, 1000, 1600" {
		t.Errorf("fclk %s", m.Offered())
	}
	if dev.PinLevel != "manual" || len(dev.Levels) == 0 || dev.Levels[0] != "auto" {
		t.Errorf("levels %v pin %s", dev.Levels, dev.PinLevel)
	}
	// a device without an fclk table has three domains
	must(t, os.Remove(filepath.Join(r.root, "bus", "pci", "devices", "0000:03:00.0", "pp_dpm_fclk")))
	dev, err = r.a.Describe(context.Background())
	if err != nil || len(dev.Domains) != 3 {
		t.Errorf("no fclk: %+v %v", dev.Domains, err)
	}
}

func TestDescribeChecksTheHelper(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, one, "")
	// the check asks sudo, without a password, about exactly the helper (the stand-in sudo accepts -l)
	if _, err := r.a.Describe(ctx); err != nil {
		t.Fatal(err)
	}
	r = newRig(t, one, "")
	must(t, os.Remove(filepath.Join(r.dir, "helper")))
	if _, err := r.a.Describe(ctx); reason(err) != "helper_missing" {
		t.Errorf("missing: %v", err)
	}
	r = newRig(t, one, "")
	must(t, os.WriteFile(filepath.Join(r.dir, "deny"), nil, 0o600))
	if _, err := r.a.Describe(ctx); reason(err) != "sudo_denied" {
		t.Errorf("denied: %v", err)
	}
}

func TestReadShowsLevelAndActiveClocks(t *testing.T) {
	r := newRig(t, one, "")
	st, err := r.a.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Level != "auto" || st.Clocks["sclk"] != 600 || st.Clocks["mclk"] != 800 || st.Clocks["fclk"] != 400 || st.Clocks["socclk"] != 600 {
		t.Errorf("%+v", st)
	}
	// text that is not a table is an error, not a guess
	must(t, os.WriteFile(filepath.Join(r.root, "bus", "pci", "devices", "0000:03:00.0", "pp_dpm_sclk"), []byte("garbage\n"), 0o644))
	if _, err := r.a.Read(context.Background()); reason(err) != "unreadable" {
		t.Errorf("garbage: %v", err)
	}
}

func TestApplyWritesTheLevelThenTheMasks(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		set  domain.GPUClockSetting
		want []string
	}{
		{"pinned: the level, then every mask; unmentioned domains get the full mask",
			domain.GPUClockSetting{Level: "manual", Clocks: map[string][]int{"mclk": {800, 1000}, "fclk": {1600}}},
			[]string{"set power_dpm_force_performance_level manual", "set pp_dpm_sclk 0 1 2", "set pp_dpm_mclk 1 2", "set pp_dpm_fclk 2", "set pp_dpm_socclk 0 1 2"}},
		{"clocks without a level mean the pin level",
			domain.GPUClockSetting{Clocks: map[string][]int{"sclk": {600}}},
			[]string{"set power_dpm_force_performance_level manual", "set pp_dpm_sclk 0", "set pp_dpm_mclk 0 1 2", "set pp_dpm_fclk 0 1 2", "set pp_dpm_socclk 0 1 2"}},
		{"auto is the helper's restore", domain.GPUClockSetting{Level: "auto"}, []string{"restore"}},
		{"no level and no clocks is auto", domain.GPUClockSetting{}, []string{"restore"}},
		{"another level writes the level only", domain.GPUClockSetting{Level: "high"}, []string{"set power_dpm_force_performance_level high"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, one, "")
			if err := r.a.Apply(ctx, c.set); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(r.helperCalls(t), "\n"); got != strings.Join(c.want, "\n") {
				t.Errorf("helper calls:\n%s\nwant:\n%s", got, strings.Join(c.want, "\n"))
			}
		})
	}
}

func TestApplyAddressesTheScannedDevice(t *testing.T) {
	r := newRig(t, one, "")
	must(t, r.a.Apply(context.Background(), domain.GPUClockSetting{Level: "auto"}))
	b, _ := os.ReadFile(r.calls)
	if strings.TrimSpace(string(b)) != "restore 0000:03:00.0" {
		t.Errorf("the helper was called with %q", b)
	}
}

func TestRestore(t *testing.T) {
	ctx := context.Background()
	t.Run("an automatic baseline is the helper's restore", func(t *testing.T) {
		r := newRig(t, one, "")
		must(t, r.a.Restore(ctx, domain.GPUClockState{Level: "auto", Clocks: map[string]int{"mclk": 800}}))
		if got := r.helperCalls(t); len(got) != 1 || got[0] != "restore" {
			t.Errorf("%v", got)
		}
	})
	t.Run("a manual baseline pins its active clocks", func(t *testing.T) {
		r := newRig(t, one, "")
		must(t, r.a.Restore(ctx, domain.GPUClockState{Level: "manual", Clocks: map[string]int{"sclk": 1500, "mclk": 800}}))
		want := "set power_dpm_force_performance_level manual|set pp_dpm_sclk 1|set pp_dpm_mclk 1|set pp_dpm_fclk 0 1 2|set pp_dpm_socclk 0 1 2"
		if got := strings.Join(r.helperCalls(t), "|"); got != want {
			t.Errorf("%s\nwant %s", got, want)
		}
	})
}

func TestApplyFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("a helper that fails", func(t *testing.T) {
		r := newRig(t, one, "")
		must(t, os.WriteFile(filepath.Join(r.dir, "fail"), nil, 0o600))
		err := r.a.Apply(ctx, domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {800}}})
		if !errors.Is(err, domain.ErrGPUApply) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("an MHz that is not a level writes nothing", func(t *testing.T) {
		r := newRig(t, one, "")
		err := r.a.Apply(ctx, domain.GPUClockSetting{Clocks: map[string][]int{"mclk": {900}}})
		if !errors.Is(err, domain.ErrGPUApply) {
			t.Errorf("err = %v", err)
		}
		if got := r.helperCalls(t); len(got) != 0 {
			t.Errorf("the helper was called: %v", got)
		}
	})
	t.Run("nothing but checked values reaches the command line", func(t *testing.T) {
		for _, level := range []string{"auto; id", "Manual", "manual'", "$(id)", "a b"} {
			r := newRig(t, one, "")
			if err := r.a.Apply(ctx, domain.GPUClockSetting{Level: level}); err == nil {
				t.Errorf("level %q was applied", level)
			}
			if _, err := os.Stat(r.calls); err == nil {
				t.Errorf("level %q reached the helper", level)
			}
		}
	})
	t.Run("no device", func(t *testing.T) {
		r := newRig(t, map[string]string{"0000:00:1f.3": "snd_hda_intel"}, "")
		if err := r.a.Apply(ctx, domain.GPUClockSetting{Level: "auto"}); reason(err) != "no_device" {
			t.Errorf("err = %v", err)
		}
	})
}
