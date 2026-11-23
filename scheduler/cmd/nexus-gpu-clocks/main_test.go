package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const addr = "0000:03:00.0"

// a table of three levels
const gpuTable = "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n"

// tree builds a fake sysfs under a temporary directory: one amdgpu device with the five
// files, a table of three levels each, and a power limit file that must never be touched.
func tree(t *testing.T) (root, dev string) {
	t.Helper()
	root = t.TempDir()
	dev = filepath.Join(root, "bus", "pci", "devices", addr)
	must(t, os.MkdirAll(dev, 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", "amdgpu"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", "snd_hda_intel"), 0o755))
	must(t, os.Symlink(filepath.Join(root, "bus", "pci", "drivers", "amdgpu"), filepath.Join(dev, "driver")))
	write(t, filepath.Join(dev, levelFile), "auto\n")
	for name, tab := range map[string]string{
		"pp_dpm_sclk":       "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n",
		"pp_dpm_mclk":       "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n",
		"pp_dpm_fclk":       "0: 400Mhz *\n1: 1000Mhz\n2: 1600Mhz\n",
		"pp_dpm_socclk":     "0: 600Mhz *\n1: 900Mhz\n2: 1200Mhz\n",
		"pp_od_clk_voltage": "OD_SCLK:\n0: 600Mhz\n",
		"power1_cap":        "100000000\n",
	} {
		write(t, filepath.Join(dev, name), tab)
	}
	return root, dev
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(text), 0o644))
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}

func do(root string, args ...string) (int, string) {
	var errOut bytes.Buffer
	code := run(root, args, &errOut)
	return code, errOut.String()
}

func TestAcceptsEveryAllowedFileAndValue(t *testing.T) {
	root, dev := tree(t)
	for _, level := range []string{"auto", "manual", "high", "low", "profile_peak"} {
		if code, msg := do(root, "set", addr, levelFile, level); code != 0 {
			t.Fatalf("level %s: %d %s", level, code, msg)
		}
		if got := read(t, filepath.Join(dev, levelFile)); got != level+"\n" {
			t.Errorf("level file holds %q", got)
		}
	}
	for _, f := range []string{"pp_dpm_sclk", "pp_dpm_mclk", "pp_dpm_fclk", "pp_dpm_socclk"} {
		for value, want := range map[string]string{"1": "1\n", "0 2": "0 2\n", "2,1": "2 1\n", "0, 1": "0 1\n"} {
			// the fake file is a plain file that the write replaces; sysfs keeps listing its levels
			write(t, filepath.Join(dev, f), gpuTable)
			if code, msg := do(root, "set", addr, f, value); code != 0 {
				t.Fatalf("%s %q: %d %s", f, value, code, msg)
			}
			if got := read(t, filepath.Join(dev, f)); got != want {
				t.Errorf("%s %q: the file holds %q, want %q", f, value, got, want)
			}
		}
	}
}

func TestRefusals(t *testing.T) {
	root, dev := tree(t)
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, outside, "0: 1Mhz\n")
	must(t, os.Symlink(outside, filepath.Join(dev, "pp_dpm_sclk")+".link"))
	// a clock file that is a symlink to somewhere else
	must(t, os.Remove(filepath.Join(dev, "pp_dpm_fclk")))
	must(t, os.Symlink(outside, filepath.Join(dev, "pp_dpm_fclk")))
	// a second device whose driver is not amdgpu
	other := filepath.Join(root, "bus", "pci", "devices", "0000:04:00.0")
	must(t, os.MkdirAll(other, 0o755))
	must(t, os.Symlink(filepath.Join(root, "bus", "pci", "drivers", "snd_hda_intel"), filepath.Join(other, "driver")))
	write(t, filepath.Join(other, "pp_dpm_sclk"), "0: 1Mhz\n")
	write(t, filepath.Join(other, levelFile), "auto\n")

	cases := []struct {
		name string
		args []string
		code int
	}{
		{"no arguments", nil, 2},
		{"wrong verb", []string{"get", addr, levelFile, "auto"}, 2},
		{"too few", []string{"set", addr, levelFile}, 2},
		{"too many", []string{"set", addr, levelFile, "auto", "x"}, 2},
		{"power limit file", []string{"set", addr, "power1_cap", "1"}, 2},
		{"overdrive file", []string{"set", addr, "pp_od_clk_voltage", "r"}, 2},
		{"traversal in the file", []string{"set", addr, "../../../../etc/passwd", "1"}, 2},
		{"traversal to a sibling", []string{"set", addr, "hwmon/hwmon1/power1_cap", "1"}, 2},
		{"absolute file", []string{"set", addr, "/etc/passwd", "1"}, 2},
		{"traversal in the address", []string{"set", "../" + addr, levelFile, "auto"}, 2},
		{"upper-case address", []string{"set", "0000:03:00.A", levelFile, "auto"}, 2},
		{"address without function", []string{"set", "0000:03:00", levelFile, "auto"}, 2},
		{"function 8", []string{"set", "0000:03:00.8", levelFile, "auto"}, 2},
		{"unknown device", []string{"set", "0000:09:00.0", levelFile, "auto"}, 2},
		{"driver is not amdgpu", []string{"set", "0000:04:00.0", levelFile, "auto"}, 2},
		{"driver is not amdgpu (clock)", []string{"set", "0000:04:00.0", "pp_dpm_sclk", "0"}, 2},
		{"symlink out of the device", []string{"set", addr, "pp_dpm_fclk", "0"}, 2},
		{"bad level", []string{"set", addr, levelFile, "turbo"}, 2},
		{"level with a newline", []string{"set", addr, levelFile, "auto\nmanual"}, 2},
		{"empty level", []string{"set", addr, levelFile, ""}, 2},
		{"empty mask", []string{"set", addr, "pp_dpm_sclk", ""}, 2},
		{"separators only", []string{"set", addr, "pp_dpm_sclk", " , "}, 2},
		{"index out of range", []string{"set", addr, "pp_dpm_sclk", "16"}, 2},
		{"index not listed", []string{"set", addr, "pp_dpm_sclk", "3"}, 2},
		{"negative index", []string{"set", addr, "pp_dpm_sclk", "-1"}, 2},
		{"not a number", []string{"set", addr, "pp_dpm_sclk", "a"}, 2},
		{"duplicate index", []string{"set", addr, "pp_dpm_sclk", "1 1"}, 2},
		{"hex index", []string{"set", addr, "pp_dpm_sclk", "0x1"}, 2},
		{"three digit index", []string{"set", addr, "pp_dpm_sclk", "001"}, 2},
	}
	for _, c := range cases {
		before := read(t, filepath.Join(dev, "pp_dpm_sclk"))
		code, msg := do(root, c.args...)
		if code != c.code {
			t.Errorf("%s: exit %d (%q), want %d", c.name, code, msg, c.code)
		}
		if c.code == 2 && !strings.Contains(msg, "nexus-gpu-clocks") {
			t.Errorf("%s: message %q", c.name, msg)
		}
		if read(t, filepath.Join(dev, "pp_dpm_sclk")) != before {
			t.Errorf("%s: a file changed", c.name)
		}
	}
	if got := read(t, outside); got != "0: 1Mhz\n" {
		t.Errorf("the file outside the device was written: %q", got)
	}
	if got := read(t, filepath.Join(dev, "power1_cap")); got != "100000000\n" {
		t.Errorf("the power limit was written: %q", got)
	}
	if got := read(t, filepath.Join(dev, "pp_od_clk_voltage")); got != "OD_SCLK:\n0: 600Mhz\n" {
		t.Errorf("pp_od_clk_voltage was written: %q", got)
	}
}

func TestWriteFailureHasItsOwnStatus(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only file")
	}
	root, dev := tree(t)
	must(t, os.Chmod(filepath.Join(dev, "pp_dpm_mclk"), 0o444))
	code, msg := do(root, "set", addr, "pp_dpm_mclk", "1")
	if code != 3 || !strings.Contains(msg, "write failed") {
		t.Errorf("exit %d %q", code, msg)
	}
}

// The root is a constant: nothing in the environment or the arguments moves it.
func TestRootIsFixed(t *testing.T) {
	if sysRoot != "/sys" {
		t.Fatalf("sysRoot = %q", sysRoot)
	}
	src, err := os.ReadFile("main.go")
	must(t, err)
	for _, banned := range []string{"os.Getenv", "os.LookupEnv", "flag."} {
		if strings.Contains(string(src), banned) {
			t.Errorf("main.go uses %s", banned)
		}
	}
}
