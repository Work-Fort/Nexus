// SPDX-License-Identifier: Apache-2.0

// Package dist holds the packaging files; its tests check their security properties.
package dist

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func TestSysusersDedicatedAccount(t *testing.T) {
	got := lines(read(t, "nexus.sysusers"))
	want := `u nexus - "Nexus compute daemon" /var/lib/nexus /usr/bin/nologin`
	if len(got) != 1 || got[0] != want {
		t.Fatalf("sysusers = %q, want only %q", got, want)
	}
}

func TestTmpfilesOwnerOnly(t *testing.T) {
	want := map[string]string{
		"/etc/nexus":                   "0750 root nexus",
		"/etc/nexus/private":           "0700 nexus nexus",
		"/var/lib/nexus":               "0700 nexus nexus",
		"/var/lib/nexus/.config":       "0700 nexus nexus",
		"/var/lib/nexus/.config/nexus": "0700 nexus nexus",
		"/var/lib/nexus/.local":        "0700 nexus nexus",
		"/var/lib/nexus/.local/share":  "0700 nexus nexus",
		"/var/lib/nexus/.local/state":  "0700 nexus nexus",
		"/run/nexus":                   "0700 nexus nexus",
		"/run/nexus/netns":             "0700 nexus nexus",
		"/run/nexus/netns/isolated":    "0700 nexus nexus",
	}
	seen := map[string]bool{}
	for _, l := range lines(read(t, "nexus.tmpfiles")) {
		f := strings.Fields(l)
		if len(f) < 5 || f[0] != "d" {
			t.Fatalf("unexpected tmpfiles line %q", l)
		}
		w, ok := want[f[1]]
		if !ok {
			t.Fatalf("unexpected path %q", f[1])
		}
		if got := strings.Join(f[2:5], " "); got != w {
			t.Errorf("%s: %q, want %q", f[1], got, w)
		}
		if f[1] != "/etc/nexus" && f[2] != "0700" {
			t.Errorf("%s must be owner-only 0700, got %s", f[1], f[2])
		}
		seen[f[1]] = true
	}
	for p := range want {
		if !seen[p] {
			t.Errorf("missing %s", p)
		}
	}
}

func TestServiceUMaskAndEnvironmentFile(t *testing.T) {
	s := lines(read(t, "nexus.service"))
	has := func(l string) bool {
		for _, x := range s {
			if x == l {
				return true
			}
		}
		return false
	}
	for _, l := range []string{"UMask=0077", "EnvironmentFile=-/etc/nexus/env", "ExecStart=%h/.local/bin/nexus daemon"} {
		if !has(l) {
			t.Errorf("nexus.service lacks %q", l)
		}
	}
}

func TestHelpersCarryNoDACCapabilities(t *testing.T) {
	inst := read(t, "../aur/nexus-virt.install")
	m := regexp.MustCompile(`(?s)<<'HELPERS'\n(.*?)\nHELPERS`).FindStringSubmatch(inst)
	if m == nil {
		t.Fatal("helper capability list not found in aur/nexus-virt.install")
	}
	helpers := lines(m[1])
	if len(helpers) < 7 {
		t.Fatalf("expected the 7 helpers, got %q", helpers)
	}
	for _, h := range helpers {
		caps := strings.ToLower(h)
		for _, bad := range []string{"cap_dac_override", "cap_dac_read_search", "=ep", "all+"} {
			if strings.Contains(caps, bad) {
				t.Errorf("helper %q carries forbidden capability %q", h, bad)
			}
		}
	}
	if !strings.Contains(read(t, "../aur/PKGBUILD"), `dist/nexus.tmpfiles "${pkgdir}/usr/lib/tmpfiles.d/nexus-virt.conf"`) {
		t.Error("PKGBUILD does not install the tmpfiles config")
	}
}

// The isolated runtime needs both binaries wherever Nexus is built or installed: the gate next to
// the daemon, and the shim under the name by which containerd finds it on PATH.
func TestIsolatedBinariesArePackaged(t *testing.T) {
	for _, bin := range []string{"nexus-isolated-gate", "containerd-shim-kata-isolated-v2"} {
		for path, want := range map[string][]string{
			"../aur/PKGBUILD":                   {"-o " + bin + " ./cmd/" + bin + "/", "install -Dm755 " + bin + ` "${pkgdir}/usr/bin/` + bin + `"`},
			"../.github/workflows/release.yaml": {"-o bin/" + bin + " ./cmd/" + bin + "/", "bin/" + bin + " "},
			"../.mise/tasks/build.sh":           {"-o build/" + bin + " ./cmd/" + bin + "/"},
			"../.mise/tasks/build/release":      {"-o build/" + bin + " ./cmd/" + bin + "/"},
			"../.mise/tasks/clean":              {"build/" + bin},
			"../.mise/tasks/install/local":      {"-m 0755 build/" + bin},
		} {
			for _, w := range want {
				if !strings.Contains(read(t, path), w) {
					t.Errorf("%s lacks %q", path, w)
				}
			}
		}
	}
	if n := strings.Count(read(t, "../.github/workflows/release.yaml"),
		"sudo install -m 0755 nexus-vm-logger nexus-isolated-gate containerd-shim-kata-isolated-v2 /usr/local/bin/"); n != 2 {
		t.Errorf("the release notes install the isolated binaries in %d of 2 places", n)
	}
}

// The two helpers of isolated Kata sandboxes are installed root:nexus 0750 everywhere, with
// exactly these capabilities. No binary may hold both cap_sys_admin and cap_sys_ptrace, or any
// DAC capability.
func TestIsolatedHelpersArePackaged(t *testing.T) {
	const release = "../.github/workflows/release.yaml"
	helpers := map[string]string{
		"nexus-isolated-netns":  "cap_sys_admin,cap_net_admin+ep",
		"nexus-isolated-verify": "cap_sys_ptrace+ep",
	}
	for bin, caps := range helpers {
		for path, want := range map[string][]string{
			"../aur/PKGBUILD":                {"-o " + bin + " ./cmd/" + bin + "/", "install -Dm750 " + bin + ` "${pkgdir}/usr/bin/` + bin + `"`},
			"../aur/nexus-virt.install":      {"\n" + bin + " " + caps + "\n", `chown root:nexus "usr/bin/${bin}"`, `chmod 0750 "usr/bin/${bin}"`},
			release:                          {"-o bin/" + bin + " ./cmd/" + bin + "/", "bin/" + bin + " "},
			"../.mise/tasks/build.sh":        {"-o build/" + bin + " ./cmd/" + bin + "/"},
			"../.mise/tasks/build/release":   {"-o build/" + bin + " ./cmd/" + bin + "/"},
			"../.mise/tasks/clean":           {"build/" + bin + " "},
			"../.mise/tasks/install/local":   {"\n" + bin + " " + caps + "\n", `install -o root -g nexus -m 0750 "build/$bin"`},
			"../.mise/tasks/uninstall/local": {"~/.local/bin/" + bin + " "},
			"../.mise/tasks/aur/test":        {`"$srcdir/` + bin + `" ./cmd/` + bin + "/", `install -Dm750 "$srcdir/` + bin + `"`},
		} {
			for _, w := range want {
				if !strings.Contains(read(t, path), w) {
					t.Errorf("%s lacks %q", path, w)
				}
			}
		}
		if n := strings.Count(read(t, release), "sudo setcap "+caps+" /usr/local/bin/"+bin+"\n"); n != 2 {
			t.Errorf("the release notes set the capability of %s in %d of 2 places", bin, n)
		}
	}
	if n := strings.Count(read(t, release),
		"sudo install -o root -g nexus -m 0750 nexus-isolated-netns nexus-isolated-verify /usr/local/bin/"); n != 2 {
		t.Errorf("the release notes install the isolated helpers in %d of 2 places", n)
	}
	for _, path := range []string{"../aur/nexus-virt.install", "../.mise/tasks/install/local", release} {
		for _, l := range lines(read(t, path)) {
			caps := strings.ToLower(l)
			if !strings.Contains(caps, "+ep") {
				continue
			}
			if strings.Contains(caps, "cap_dac_") {
				t.Errorf("%s grants a DAC capability: %q", path, l)
			}
			if strings.Contains(caps, "cap_sys_admin") && strings.Contains(caps, "cap_sys_ptrace") {
				t.Errorf("%s combines cap_sys_admin and cap_sys_ptrace: %q", path, l)
			}
			for bin, want := range helpers {
				if strings.Contains(caps, bin) && !slices.Contains(strings.Fields(caps), want) {
					t.Errorf("%s: %s must hold exactly %s: %q", path, bin, want, l)
				}
			}
		}
	}
}
