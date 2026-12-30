// SPDX-License-Identifier: Apache-2.0

package kataconf

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRequireQEMU(t *testing.T) {
	const qemu = "[hypervisor.qemu]\npath = \"/q\"\n"
	for name, tc := range map[string]struct {
		main, dropIn string
		ok           bool
	}{
		"qemu":                      {qemu, "", true},
		"qemu selected":             {qemu + "[runtime]\nhypervisor_name = \"qemu\"\n", "", true},
		"harmless drop-in":          {qemu, "[hypervisor.qemu]\ndefault_vcpus = 2\n", true},
		"another one selected":      {qemu + "[runtime]\nhypervisor_name = \"dragonball\"\n", "", false},
		"firecracker":               {"[hypervisor.firecracker]\npath = \"/f\"\n", "", false},
		"two hypervisors":           {qemu + "[hypervisor.clh]\npath = \"/c\"\n", "", false},
		"a second one by drop-in":   {qemu, "[hypervisor.clh]\npath = \"/c\"\n", false},
		"another selected, drop-in": {qemu, "[runtime]\nhypervisor_name = \"clh\"\n", false},
		"no hypervisor":             {"[runtime]\n", "", false},
		"empty":                     {"", "", false},
		"not TOML":                  {"[hypervisor", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "configuration.toml")
			write(t, p, tc.main)
			if tc.dropIn != "" {
				write(t, filepath.Join(filepath.Dir(p), "config.d", "10-x.toml"), tc.dropIn)
			}
			if err := RequireQEMU(p); (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrRefused)) {
				t.Fatalf("got %v, want ok=%t", err, tc.ok)
			}
		})
	}
}

func TestRequireQEMUPath(t *testing.T) {
	dir := t.TempDir()
	for name, p := range map[string]string{
		"unset": "", "relative": "configuration.toml", "unclean": dir + "/../x.toml",
		"missing": filepath.Join(dir, "configuration.toml"), "a directory": dir,
	} {
		if err := RequireQEMU(p); !errors.Is(err, ErrRefused) {
			t.Errorf("%s (%q): %v", name, p, err)
		}
	}
}
