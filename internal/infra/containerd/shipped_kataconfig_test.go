// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	toml "github.com/pelletier/go-toml/v2"
)

const shippedKataConfig = "../../../dist/kata-configuration.toml"

// flattenLeaves returns every leaf of a parsed TOML table by dotted path.
func flattenLeaves(prefix string, m map[string]any, out map[string]any) {
	for k, v := range m {
		p := k
		if prefix != "" {
			p = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flattenLeaves(p, sub, out)
			continue
		}
		out[p] = v
	}
}

func loadShipped(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(shippedKataConfig)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := toml.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	flattenLeaves("", m, out)
	return out
}

// loadParsedKeys reads a vendored key list of the kata-types structs
// ("<section> <key>" per line).
func loadParsedKeys(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		keys[line] = true
	}
	return keys
}

// kataSection maps a dotted leaf path to the kata-types section and key that
// parse it (sub-tables such as [hypervisor.qemu.factory] are flattened or
// nested into the same Rust section).
func kataSection(path string) (section, key string) {
	parts := strings.Split(path, ".")
	key = parts[len(parts)-1]
	switch {
	case strings.HasPrefix(path, "hypervisor.qemu."):
		return "hypervisor.qemu", key
	case strings.HasPrefix(path, "agent.kata."):
		return "agent.kata", key
	default:
		return parts[0], key
	}
}

// Every key of the shipped file must be one that runtime-rs deserializes at
// 4.4.0 and 4.5.0 (kata-types), so a Go-runtime key, which runtime-rs ignores
// silently, can't slip back in. A key that only 4.5.0 parses is fine on 4.4.0
// (ignored there, default applies) but must be parsed by at least 4.5.0.
func TestShippedKataConfigKeysAreParsedByRuntimeRS(t *testing.T) {
	shipped := loadShipped(t)
	k44 := loadParsedKeys(t, "testdata/kata-types-4.4.0-keys.txt")
	k45 := loadParsedKeys(t, "testdata/kata-types-4.5.0-keys.txt")
	var bad []string
	for p := range shipped {
		s, k := kataSection(p)
		id := s + " " + k
		if !k44[id] && !k45[id] {
			bad = append(bad, p)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("keys not parsed by kata-types 4.4.0 or 4.5.0: %v", bad)
	}
}

// The effective values that Nexus has always run with must not flip when the
// file is rebased on a newer template. reclaim_guest_freed_memory is the one
// deliberate change.
func TestShippedKataConfigEffectiveValues(t *testing.T) {
	shipped := loadShipped(t)
	want := map[string]any{
		"hypervisor.qemu.kernel":                     "/usr/share/nexus/vmlinux",
		"hypervisor.qemu.rootfs_type":                "ext4",
		"hypervisor.qemu.shared_fs":                  "virtio-fs",
		"hypervisor.qemu.virtio_fs_cache":            "auto",
		"hypervisor.qemu.disable_image_nvdimm":       false,
		"hypervisor.qemu.enable_mem_prealloc":        false,
		"hypervisor.qemu.enable_hugepages":           false,
		"hypervisor.qemu.enable_virtio_mem":          false,
		"hypervisor.qemu.reclaim_guest_freed_memory": true,
		"runtime.sandbox_cgroup_only":                false,
		"runtime.static_sandbox_resource_mgmt":       false,
		"runtime.disable_guest_seccomp":              true,
		"hypervisor.qemu.cold_plug_vfio":             "no-port",
		"hypervisor.qemu.pcie_root_port":             int64(0),
		"hypervisor.qemu.default_memory":             int64(2048),
		"hypervisor.qemu.default_vcpus":              int64(1),
		"hypervisor.qemu.kernel_params":              "cgroup_no_v1=all systemd.unified_cgroup_hierarchy=1",
	}
	for k, w := range want {
		if got, ok := shipped[k]; !ok || got != w {
			t.Errorf("%s = %v (present=%v), want %v", k, got, ok, w)
		}
	}
	strs := func(k string, w ...string) {
		t.Helper()
		got, _ := shipped[k].([]any)
		if len(got) != len(w) {
			t.Errorf("%s = %v, want %v", k, got, w)
			return
		}
		for i := range w {
			if got[i] != w[i] {
				t.Errorf("%s = %v, want %v", k, got, w)
			}
		}
	}
	strs("hypervisor.qemu.enable_annotations", "enable_iommu", "virtio_fs_extra_args", "kernel_params", "kernel_verity_params")
	strs("hypervisor.qemu.virtio_fs_extra_args", "--thread-pool-size=1", "--announce-submounts")
}

// Reclaim must be the only change by construction, in both directions: the
// shipped file sets exactly the keys the previous shipped file set (vendored
// whole as testdata), with the same values, plus reclaim_guest_freed_memory
// (the only key whose value differs). Template keys the old file never set
// stay commented out so runtime-rs keeps its built-in defaults; a dropped
// key fails just as an added one does.
func TestShippedKataConfigEqualsPreviousPlusReclaim(t *testing.T) {
	data, err := os.ReadFile("testdata/previous-shipped-kata-config.toml")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := toml.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	prev := map[string]any{}
	flattenLeaves("", m, prev)
	k44 := loadParsedKeys(t, "testdata/kata-types-4.4.0-keys.txt")
	k45 := loadParsedKeys(t, "testdata/kata-types-4.5.0-keys.txt")
	parsed := func(p string) bool {
		s, k := kataSection(p)
		return k44[s+" "+k] || k45[s+" "+k]
	}
	const reclaim = "hypervisor.qemu.reclaim_guest_freed_memory"
	// Only keys runtime-rs parses matter (it ignores the rest).
	want := map[string]any{}
	for p, v := range prev {
		if parsed(p) {
			want[p] = v
		}
	}
	want[reclaim] = true
	got := map[string]any{}
	for p, v := range loadShipped(t) {
		got[p] = v
	}
	for p, w := range want {
		g, ok := got[p]
		if !ok {
			t.Errorf("%s dropped (old value %v)", p, w)
			continue
		}
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s = %v, previous file had %v", p, g, w)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s newly set (comment it out)", p)
		}
	}
}
