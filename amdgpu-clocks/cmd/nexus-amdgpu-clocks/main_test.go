// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testAddr = "0000:03:00.0"

var testUser = who{sudoUser: "kaz", uid: 1000}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(text), 0o644))
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}

func addDevice(t *testing.T, root, addr, driver string) string {
	t.Helper()
	dev := filepath.Join(root, "bus", "pci", "devices", addr)
	must(t, os.MkdirAll(dev, 0o755))
	must(t, os.Symlink(filepath.Join(root, "bus", "pci", "drivers", driver), filepath.Join(dev, "driver")))
	writeFile(t, filepath.Join(dev, levelFile), "auto\n")
	for name, tab := range map[string]string{
		"pp_dpm_sclk":       "0: 600Mhz *\n1: 1500Mhz\n2: 2500Mhz\n",
		"pp_dpm_mclk":       "0: 400Mhz\n1: 800Mhz *\n2: 1000Mhz\n",
		"pp_dpm_fclk":       "0: 400Mhz *\n1: 1000Mhz\n2: 1600Mhz\n",
		"pp_dpm_socclk":     "0: 600Mhz *\n1: 900Mhz\n2: 1200Mhz\n",
		"pp_od_clk_voltage": "OD_SCLK:\n0: 600Mhz\n",
		"power1_cap":        "100000000\n",
	} {
		writeFile(t, filepath.Join(dev, name), tab)
	}
	return dev
}

func tree(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", "amdgpu"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "bus", "pci", "drivers", "snd_hda_intel"), 0o755))
	return root, addDevice(t, root, testAddr, "amdgpu")
}

type memJournal struct {
	buf      bytes.Buffer
	calls    int
	failFrom int
}

func (m *memJournal) Notice(msg string) error {
	m.calls++
	if m.failFrom > 0 && m.calls >= m.failFrom {
		return errors.New("journal failed")
	}
	m.buf.WriteString(msg + "\n")
	return nil
}

type result struct {
	code        int
	out, errOut string
	journal     string
}

func do(root string, args ...string) result {
	m := &memJournal{}
	return doJ(root, m, m, args...)
}

func doJ(root string, j journal, m *memJournal, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(root, args, &out, &errOut, j, testUser)
	jtxt := ""
	if m != nil {
		jtxt = m.buf.String()
	}
	return result{code: code, out: out.String(), errOut: errOut.String(), journal: jtxt}
}

func TestDescribeAndRead(t *testing.T) {
	root, _ := tree(t)

	r := do(root, "describe", "--device", testAddr, "--fixed", "sclk,mclk")
	if r.code != exitOK {
		t.Fatalf("describe failed (%d): %s", r.code, r.errOut)
	}
	var desc struct {
		ID       string   `json:"id"`
		PinLevel string   `json:"pin_level"`
		Levels   []string `json:"levels"`
		Domains  []struct {
			Name     string `json:"name"`
			MHz      []int  `json:"mhz"`
			Settable bool   `json:"settable"`
		} `json:"domains"`
	}
	must(t, json.Unmarshal([]byte(r.out), &desc))
	if desc.ID != testAddr || desc.PinLevel != "manual" || len(desc.Domains) != 4 {
		t.Fatalf("describe unexpected: %+v", desc)
	}
	for _, dom := range desc.Domains {
		wantSet := dom.Name != "sclk" && dom.Name != "mclk"
		if dom.Settable != wantSet {
			t.Fatalf("%s settable = %v, want %v", dom.Name, dom.Settable, wantSet)
		}
	}

	rr := do(root, "read", "--fixed", "sclk")
	if rr.code != exitOK {
		t.Fatalf("read failed (%d): %s", rr.code, rr.errOut)
	}
	var st struct {
		Level  string         `json:"level"`
		Clocks map[string]int `json:"clocks"`
	}
	must(t, json.Unmarshal([]byte(rr.out), &st))
	if st.Level != "auto" || st.Clocks["mclk"] != 800 || st.Clocks["sclk"] != 600 {
		t.Fatalf("read unexpected: %+v", st)
	}
}

func TestDescribeUnavailableReasons(t *testing.T) {
	empty := t.TempDir()
	r := do(empty, "describe")
	if r.code != exitRefused || !strings.Contains(r.out, `"unavailable":"no_device"`) {
		t.Fatalf("empty describe = %+v", r)
	}

	root, _ := tree(t)
	_ = addDevice(t, root, "0000:44:00.0", "amdgpu")
	r2 := do(root, "describe")
	if r2.code != exitRefused || !strings.Contains(r2.out, `"unavailable":"several_devices"`) {
		t.Fatalf("two devices describe = %+v", r2)
	}

	_ = addDevice(t, root, "0000:04:00.0", "snd_hda_intel")
	r3 := do(root, "read", "--device", "0000:04:00.0")
	if r3.code != exitRefused || !strings.Contains(r3.out, `"unavailable":"device_not_supported"`) {
		t.Fatalf("non-amdgpu read = %+v", r3)
	}
}

func TestApplyAndRestore(t *testing.T) {
	root, dev := tree(t)

	// Apply pinned clocks with fixed sclk/mclk: sets manual, writes requested fclk & all socclk indices, skips sclk/mclk
	r := do(root, "apply", "--fixed", "sclk,mclk", "--level", "manual", "--clock", "fclk=1000,1600")
	if r.code != exitOK {
		t.Fatalf("apply failed (%d): %s", r.code, r.errOut)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dev, levelFile))); got != "manual" {
		t.Fatalf("level = %q, want manual", got)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dev, "pp_dpm_fclk"))); got != "1 2" {
		t.Fatalf("fclk = %q, want '1 2'", got)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dev, "pp_dpm_socclk"))); got != "0 1 2" {
		t.Fatalf("socclk = %q, want '0 1 2'", got)
	}
	if got := readFile(t, filepath.Join(dev, "pp_dpm_sclk")); !strings.Contains(got, "600Mhz") {
		t.Fatalf("fixed sclk was overwritten: %q", got)
	}
	if !strings.Contains(r.journal, "phase=intent") || !strings.Contains(r.journal, "phase=result") || !strings.Contains(r.journal, "sudo_user=kaz") {
		t.Fatalf("missing journal audit lines:\n%s", r.journal)
	}

	// Refuses pinning a fixed domain or unsupported MHz before any write
	if bad := do(root, "apply", "--fixed", "sclk", "--clock", "sclk=1500"); bad.code != exitRefused || bad.journal != "" {
		t.Fatalf("pinning fixed domain should refuse cleanly: %+v", bad)
	}
	if bad := do(root, "apply", "--clock", "fclk=999"); bad.code != exitRefused || bad.journal != "" {
		t.Fatalf("bad MHz should refuse cleanly: %+v", bad)
	}
	if bad := do(root, "apply", "--level", "high", "--clock", "fclk=1000"); bad.code != exitRefused {
		t.Fatalf("clocks with non-manual level should refuse: %+v", bad)
	}

	// Restore fake kernel sysfs clock tables (on real sysfs, writing indices updates * markers while preserving table rows).
	writeFile(t, filepath.Join(dev, "pp_dpm_fclk"), "0: 400Mhz\n1: 1000Mhz *\n2: 1600Mhz\n")
	writeFile(t, filepath.Join(dev, "pp_dpm_socclk"), "0: 600Mhz *\n1: 900Mhz\n2: 1200Mhz\n")

	// Restore back to auto skips fixed domains and leaves power_dpm_force_performance_level at auto
	res := do(root, "restore", "--fixed", "sclk,mclk", "--level", "auto")
	if res.code != exitOK {
		t.Fatalf("restore auto failed (%d): %s", res.code, res.errOut)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dev, levelFile))); got != "auto" {
		t.Fatalf("restored level = %q, want auto", got)
	}
	if !strings.Contains(res.journal, "restore: sclk skipped as asked") {
		t.Fatalf("restore journal should record skipped sclk:\n%s", res.journal)
	}

	writeFile(t, filepath.Join(dev, "pp_dpm_fclk"), "0: 400Mhz *\n1: 1000Mhz\n2: 1600Mhz\n")
	// Restore to manual baseline
	resMan := do(root, "restore", "--fixed", "sclk", "--level", "manual", "--clock", "sclk=600", "--clock", "fclk=1600")
	if resMan.code != exitOK {
		t.Fatalf("restore manual failed (%d): %s", resMan.code, resMan.errOut)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(dev, "pp_dpm_fclk"))); got != "2" {
		t.Fatalf("restored fclk = %q, want '2'", got)
	}
}

func TestLegacyAndSecurityGuards(t *testing.T) {
	root, dev := tree(t)

	// Legacy show/set/restore --skip still work
	sh := do(root, "show", testAddr)
	if sh.code != exitOK || !strings.Contains(sh.out, testAddr) {
		t.Fatalf("show failed: %+v", sh)
	}
	st := do(root, "set", levelFile, "high")
	if st.code != exitOK || strings.TrimSpace(readFile(t, filepath.Join(dev, levelFile))) != "high" {
		t.Fatalf("legacy set failed: %+v", st)
	}
	rst := do(root, "restore", testAddr, "--skip", "sclk")
	if rst.code != exitOK || strings.TrimSpace(readFile(t, filepath.Join(dev, levelFile))) != "auto" {
		t.Fatalf("legacy restore failed: %+v", rst)
	}

	// Disallowed files and symlinks are refused
	for _, args := range [][]string{
		{"set", "pp_od_clk_voltage", "0"},
		{"set", "power1_cap", "100"},
		{"apply", "--unknown", "x"},
		{"describe", "--extra"},
	} {
		if r := do(root, args...); r.code != exitRefused {
			t.Fatalf("args %v code = %d, want %d", args, r.code, exitRefused)
		}
	}

	// Symlink escape refusal
	outside := filepath.Join(t.TempDir(), "escape")
	writeFile(t, outside, "auto\n")
	must(t, os.Remove(filepath.Join(dev, levelFile)))
	must(t, os.Symlink(outside, filepath.Join(dev, levelFile)))
	if r := do(root, "set", levelFile, "high"); r.code != exitRefused {
		t.Fatalf("symlink escape should be refused, got %+v", r)
	}

	// Missing journal refuses writes
	root2, dev2 := tree(t)
	if r := doJ(root2, nil, nil, "apply", "--level", "high"); r.code != exitWrite {
		t.Fatalf("nil journal code = %d, want %d", r.code, exitWrite)
	}
	if !reflect.DeepEqual(strings.TrimSpace(readFile(t, filepath.Join(dev2, levelFile))), "auto") {
		t.Fatal("nil journal modified sysfs")
	}

	// --version
	ver := do(root2, "--version")
	if ver.code != exitOK || !strings.HasPrefix(ver.out, "nexus-amdgpu-clocks ") {
		t.Fatalf("version output unexpected: %+v", ver)
	}
}
