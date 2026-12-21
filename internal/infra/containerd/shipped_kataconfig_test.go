// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"os"
	"sort"
	"testing"

	toml "github.com/pelletier/go-toml/v2"
)

const shippedKataConfig = "../../../dist/kata-configuration.toml"

// flattenKeys returns the dotted path of every leaf key of a parsed TOML table.
func flattenKeys(prefix string, m map[string]any, out map[string]bool) {
	for k, v := range m {
		p := k
		if prefix != "" {
			p = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flattenKeys(p, sub, out)
			continue
		}
		out[p] = true
	}
}

func loadTOML(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := toml.Unmarshal(data, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

// The shipped file must only have keys that the runtime-rs template of Kata
// 4.5.0 has, so a Go-runtime key (which runtime-rs ignores silently) can't
// slip back in. Keys that 4.4.0 doesn't know yet are listed in newIn45; 4.4.0
// ignores them, and their values are the defaults.
func TestShippedKataConfigKeysAreRuntimeRS(t *testing.T) {
	shipped := map[string]bool{}
	flattenKeys("", loadTOML(t, shippedKataConfig), shipped)
	tpl45 := map[string]bool{}
	flattenKeys("", loadTOML(t, "testdata/kata-runtime-rs-4.5.0-template.toml"), tpl45)
	tpl44 := map[string]bool{}
	flattenKeys("", loadTOML(t, "testdata/kata-runtime-rs-4.4.0-template.toml"), tpl44)

	var extra []string
	for k := range shipped {
		if !tpl45[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("keys in the shipped Kata config that runtime-rs 4.5.0 doesn't have: %v", extra)
	}

	newIn45 := map[string]bool{
		"hypervisor.qemu.cpu_model": true,
		"runtime.otlp_endpoint":     true,
		"runtime.otlp_user":         true,
		"runtime.otlp_password":     true,
	}
	for k := range shipped {
		if !tpl44[k] && !newIn45[k] {
			t.Errorf("key %s is not in the runtime-rs 4.4.0 template", k)
		}
	}
}

// reclaim_guest_freed_memory adds a virtio-balloon with free-page-reporting, so
// memory that a guest frees leaves the /dev/shm files that back it.
func TestShippedKataConfigReclaimsFreedMemory(t *testing.T) {
	cfg := loadTOML(t, shippedKataConfig)
	qemu := cfg["hypervisor"].(map[string]any)["qemu"].(map[string]any)
	if got, _ := qemu["reclaim_guest_freed_memory"].(bool); !got {
		t.Error("reclaim_guest_freed_memory must be true")
	}
	if got := qemu["enable_mem_prealloc"]; got != false {
		t.Errorf("enable_mem_prealloc = %v, want false", got)
	}
	if got := qemu["enable_hugepages"]; got != false {
		t.Errorf("enable_hugepages = %v, want false", got)
	}
	if got := qemu["enable_virtio_mem"]; got != false {
		t.Errorf("enable_virtio_mem = %v, want false", got)
	}
}
