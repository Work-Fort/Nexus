package machine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nexus/internal/domain"
	"nexus/internal/infra/machine"
)

// generic fixture levels, not any real device's table
var gpuTables = map[string]string{
	"pp_dpm_sclk":   "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n",
	"pp_dpm_mclk":   "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n",
	"pp_dpm_fclk":   "0: 400Mhz *\n1: 1000Mhz\n2: 1600Mhz\n",
	"pp_dpm_socclk": "0: 600Mhz *\n1: 900Mhz\n2: 1200Mhz\n",
}

// sysfs is a fake /sys with the given devices: address -> driver name. Every device has the
// clock files, and a card entry in /class/drm.
type sysfs struct{ root string }

func newSysfs(t *testing.T, devices map[string]string) sysfs {
	t.Helper()
	root := t.TempDir()
	card := 0
	for addr, drv := range devices {
		dev := filepath.Join(root, "bus", "pci", "devices", addr)
		must(t, os.MkdirAll(dev, 0o755))
		must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", drv), 0o755))
		must(t, os.Symlink(filepath.Join(root, "bus", "pci", "drivers", drv), filepath.Join(dev, "driver")))
		must(t, os.WriteFile(filepath.Join(dev, domain.GPULevelFile), []byte("auto\n"), 0o644))
		for f, text := range gpuTables {
			must(t, os.WriteFile(filepath.Join(dev, f), []byte(text), 0o644))
		}
		c := filepath.Join(root, "class", "drm", "card"+string(rune('0'+card)))
		must(t, os.MkdirAll(c, 0o755))
		must(t, os.Symlink(dev, filepath.Join(c, "device")))
		card++
	}
	// a connector entry, which has no device directory
	must(t, os.MkdirAll(filepath.Join(root, "class", "drm", "card0-DP-1"), 0o755))
	return sysfs{root: root}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// gpuShell returns the local adapter over a fake sysfs, with a stand-in "sudo" and helper
// that record what they are asked to do in calls.log. Files named fail and deny in the
// returned directory make the helper fail and sudo refuse.
func gpuShell(t *testing.T, fs sysfs, device string) (domain.Machine, string, string) {
	t.Helper()
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls.log")
	helper := filepath.Join(bin, "helper")
	must(t, os.WriteFile(helper, []byte("#!/usr/bin/env bash\necho \"$*\" >> \""+calls+"\"\n[ ! -e \""+bin+"/fail\" ]\n"), 0o755))
	sudo := filepath.Join(bin, "fakesudo")
	must(t, os.WriteFile(sudo, []byte("#!/usr/bin/env bash\necho \"sudo $*\" >> \""+calls+"\"\n[ ! -e \""+bin+"/deny\" ] || exit 1\n[ \"$1\" = -n ] && shift\nif [ \"$1\" = -l ]; then exit 0; fi\nexec \"$@\"\n"), 0o755))
	home := filepath.Join(t.TempDir(), "home")
	must(t, os.MkdirAll(home, 0o700))
	t.Setenv("HOME", home)
	m, err := machine.NewLocal(machine.ShellConfig{Unit: ".config/containers/systemd/gufo.container", Backup: ".local/share/nexus/b", Service: "gufo.service",
		Timeout: 20 * time.Second, GPU: machine.GPUConfig{Device: device, Helper: helper, Sudo: sudo, SysRoot: fs.root}})
	must(t, err)
	return m, calls, bin
}

func reason(err error) string {
	var g *domain.GPUError
	if errors.As(err, &g) {
		return g.Reason
	}
	if err == nil {
		return "none"
	}
	return "other: " + err.Error()
}

func TestShellFindsTheOneAmdgpuDevice(t *testing.T) {
	ctx := context.Background()
	m, _, _ := gpuShell(t, newSysfs(t, map[string]string{"0000:03:00.0": "amdgpu", "0000:00:1f.3": "snd_hda_intel"}), "")
	if got, err := m.GPUDevice(ctx); err != nil || got != "0000:03:00.0" {
		t.Errorf("device %q %v", got, err)
	}
	none, _, _ := gpuShell(t, newSysfs(t, map[string]string{"0000:00:1f.3": "snd_hda_intel"}), "")
	if _, err := none.GPUDevice(ctx); reason(err) != "no_device" {
		t.Errorf("no amdgpu device: %v", err)
	}
	two := newSysfs(t, map[string]string{"0000:03:00.0": "amdgpu", "0000:44:00.0": "amdgpu"})
	several, _, _ := gpuShell(t, two, "")
	if _, err := several.GPUDevice(ctx); reason(err) != "several_devices" {
		t.Errorf("two devices: %v", err)
	}
	// naming one settles it
	named, _, _ := gpuShell(t, two, "0000:44:00.0")
	if got, err := named.GPUDevice(ctx); err != nil || got != "0000:44:00.0" {
		t.Errorf("named device %q %v", got, err)
	}
	// a configured device that is not an amdgpu device here
	wrong, _, _ := gpuShell(t, newSysfs(t, map[string]string{"0000:03:00.0": "amdgpu", "0000:00:1f.3": "snd_hda_intel"}), "0000:00:1f.3")
	if _, err := wrong.GPUDevice(ctx); reason(err) != "device_not_amdgpu" {
		t.Errorf("wrong device: %v", err)
	}
	bad, _, _ := gpuShell(t, two, "0000:03:00")
	if _, err := bad.GPUDevice(ctx); reason(err) != "bad_device" {
		t.Errorf("bad address: %v", err)
	}
}

func TestShellReadsTheClocks(t *testing.T) {
	fs := newSysfs(t, map[string]string{"0000:03:00.0": "amdgpu"})
	m, _, _ := gpuShell(t, fs, "")
	r, err := m.GPURead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Level != "auto" || len(r.Tables) != 4 {
		t.Fatalf("%+v", r)
	}
	if mhz, _ := r.Active("mclk"); mhz != 800 {
		t.Errorf("mclk active %d", mhz)
	}
	if got := r.Offered("fclk"); got != "400, 1000, 1600" {
		t.Errorf("offered %q", got)
	}
	// a device without an fclk table reads with three domains
	dev := filepath.Join(fs.root, "bus", "pci", "devices", "0000:03:00.0")
	must(t, os.Remove(filepath.Join(dev, "pp_dpm_fclk")))
	r, err = m.GPURead(context.Background())
	if err != nil || len(r.Tables) != 3 || len(r.Tables["fclk"]) != 0 {
		t.Errorf("no fclk: %+v %v", r, err)
	}
	// text that is not a table is an error, not a guess
	must(t, os.WriteFile(filepath.Join(dev, "pp_dpm_sclk"), []byte("garbage\n"), 0o644))
	if _, err := m.GPURead(context.Background()); reason(err) != "unreadable" {
		t.Errorf("garbage: %v", err)
	}
}

func TestShellHelperCheckAndWrites(t *testing.T) {
	ctx := context.Background()
	fs := newSysfs(t, map[string]string{"0000:03:00.0": "amdgpu"})
	m, calls, bin := gpuShell(t, fs, "")
	if err := m.GPUHelper(ctx); err != nil {
		t.Fatal(err)
	}
	h := filepath.Join(bin, "helper")
	// the check asks sudo, without a password, about exactly the helper
	if b, _ := os.ReadFile(calls); !strings.Contains(string(b), "sudo -n -l "+h) {
		t.Errorf("the check: %s", b)
	}
	must(t, os.Remove(calls))
	must(t, m.GPUWrite(ctx, domain.GPULevelFile, "manual"))
	must(t, m.GPUWrite(ctx, "pp_dpm_mclk", "1 2"))
	b, _ := os.ReadFile(calls)
	for _, want := range []string{"sudo -n " + h + " set 0000:03:00.0 power_dpm_force_performance_level manual", "sudo -n " + h + " set 0000:03:00.0 pp_dpm_mclk 1 2"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %q in:\n%s", want, b)
		}
	}
	// nothing but the five files and checked values reaches the command line
	for _, c := range []struct{ file, value string }{
		{"power1_cap", "1"}, {"pp_od_clk_voltage", "r"}, {"../pp_dpm_sclk", "1"}, {"pp_dpm_sclk", "1; touch x"}, {"pp_dpm_sclk", "'1'"},
		{"pp_dpm_sclk", ""}, {"pp_dpm_sclk", "1,2"}, {domain.GPULevelFile, "auto; id"}, {domain.GPULevelFile, "Auto"}, {domain.GPULevelFile, ""},
	} {
		_ = os.Remove(calls)
		if err := m.GPUWrite(ctx, c.file, c.value); err == nil {
			t.Errorf("%q %q was written", c.file, c.value)
		}
		if _, err := os.Stat(calls); err == nil {
			t.Errorf("%q %q reached a command", c.file, c.value)
		}
	}
	// a helper that fails is an error
	must(t, os.WriteFile(filepath.Join(bin, "fail"), nil, 0o600))
	if err := m.GPUWrite(ctx, "pp_dpm_mclk", "1"); err == nil || !strings.Contains(err.Error(), "helper") {
		t.Errorf("failing helper: %v", err)
	}
	// sudo that refuses
	must(t, os.WriteFile(filepath.Join(bin, "deny"), nil, 0o600))
	if err := m.GPUHelper(ctx); reason(err) != "sudo_denied" {
		t.Errorf("denied: %v", err)
	}
}

func TestShellHelperMissing(t *testing.T) {
	fs := newSysfs(t, map[string]string{"0000:03:00.0": "amdgpu"})
	m, _, bin := gpuShell(t, fs, "")
	must(t, os.Remove(filepath.Join(bin, "helper")))
	if err := m.GPUHelper(context.Background()); reason(err) != "helper_missing" {
		t.Errorf("%v", err)
	}
}

func TestFakeGPU(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f, err := machine.NewFake(dir)
	must(t, err)
	if _, err := f.GPUDevice(ctx); reason(err) != "no_device" {
		t.Errorf("no gpu directory: %v", err)
	}
	must(t, machine.SetFakeGPU(dir, "auto", map[string][]int{"sclk": {600, 1500, 2500}, "mclk": {400, 800, 1000}, "fclk": {400, 1000, 1600}, "socclk": {600, 900, 1200}}))
	if _, err := f.GPUDevice(ctx); err != nil {
		t.Fatal(err)
	}
	must(t, f.GPUWrite(ctx, domain.GPULevelFile, "manual"))
	must(t, f.GPUWrite(ctx, "pp_dpm_mclk", "1 2"))
	r, err := f.GPURead(ctx)
	if err != nil || r.Level != "manual" {
		t.Fatalf("%+v %v", r, err)
	}
	if mhz, _ := r.Active("mclk"); mhz != 800 {
		t.Errorf("mclk %d", mhz)
	}
	if got := machine.GPUCalls(dir); len(got) != 2 || got[1] != "pp_dpm_mclk 1 2" {
		t.Errorf("calls %v", got)
	}
	if err := f.GPUWrite(ctx, "power1_cap", "1"); err == nil {
		t.Error("a file outside the five was written")
	}
	must(t, os.WriteFile(filepath.Join(dir, "gpu", "fail_write"), []byte("pp_dpm_fclk *\n"), 0o600))
	if err := f.GPUWrite(ctx, "pp_dpm_fclk", "0"); err == nil {
		t.Error("an injected failure did not fail")
	}
	must(t, os.WriteFile(filepath.Join(dir, "gpu", "helper_missing"), nil, 0o600))
	if err := f.GPUHelper(ctx); reason(err) != "helper_missing" {
		t.Errorf("%v", err)
	}
}
