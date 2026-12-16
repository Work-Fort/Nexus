// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

func kataConfigAt(path string) KataConfigFunc {
	return func(context.Context) (string, map[string]any, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", nil, err
		}
		var settings map[string]any
		err = toml.Unmarshal(data, &settings)
		return path, settings, err
	}
}

func TestKataKernelPicksHypervisor(t *testing.T) {
	for _, tc := range []struct{ config, want string }{
		{"[hypervisor.clh]\nkernel = 'c'", "c"},
		{"[hypervisor.firecracker]\nkernel = 'f'\n[hypervisor.qemu]\nkernel = 'q'", "q"},
		{"[hypervisor.clh]\nkernel = 'c'\n[hypervisor.qemu]\nkernel = 'q'\n[runtime]\nhypervisor_name = 'clh'", "c"},
		{"[hypervisor.qemu]\nkernel = 'q'\n[runtime]\nhypervisor_name = 'clh'", ""},
		{"hypervisor = 1", ""},
		{"", ""},
	} {
		var settings map[string]any
		if err := toml.Unmarshal([]byte(tc.config), &settings); err != nil {
			t.Fatal(err)
		}
		if got := kataKernel(settings); got != tc.want {
			t.Errorf("%q: kernel %q, want %q", tc.config, got, tc.want)
		}
	}
}

// fakeKernel returns bytes that mimic a real kernel's embedded version string.
func fakeKernel(version string) []byte {
	return []byte(fmt.Sprintf("\x00Linux version %s (builder@host) #1 SMP\x00", version))
}

func TestKataKernelCheckHealthy(t *testing.T) {
	dir := t.TempDir()

	kernelPath := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(kernelPath, fakeKernel("6.19.5"), 0o644); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(dir, "configuration.toml")
	config := `[hypervisor.qemu]
kernel = "` + kernelPath + `"
`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt(configPath))
	result := chk.Check(context.Background())

	if result.Status != StatusHealthy {
		t.Fatalf("expected healthy, got %s: %s", result.Status, result.Message)
	}
	if result.Message == "" {
		t.Fatal("expected non-empty message")
	}
}

func TestKataKernelCheckDegradedWrongVersion(t *testing.T) {
	dir := t.TempDir()

	kernelPath := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(kernelPath, fakeKernel("6.18.0"), 0o644); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(dir, "configuration.toml")
	config := `[hypervisor.qemu]
kernel = "` + kernelPath + `"
`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt(configPath))
	result := chk.Check(context.Background())

	if result.Status != StatusDegraded {
		t.Fatalf("expected degraded, got %s: %s", result.Status, result.Message)
	}
	if result.Message == "" {
		t.Fatal("expected non-empty message")
	}
}

func TestKataKernelCheckDegradedMissingFile(t *testing.T) {
	dir := t.TempDir()

	kernelPath := filepath.Join(dir, "vmlinux")

	configPath := filepath.Join(dir, "configuration.toml")
	config := `[hypervisor.qemu]
kernel = "` + kernelPath + `"
`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt(configPath))
	result := chk.Check(context.Background())

	if result.Status != StatusDegraded {
		t.Fatalf("expected degraded, got %s: %s", result.Status, result.Message)
	}
	if result.Message == "" {
		t.Fatal("expected non-empty message")
	}
}

func TestKataKernelCheckDegradedNoConfig(t *testing.T) {
	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt("/nonexistent/path/configuration.toml"))
	result := chk.Check(context.Background())

	if result.Status != StatusDegraded {
		t.Fatalf("expected degraded, got %s: %s", result.Status, result.Message)
	}
	if result.Message == "" {
		t.Fatal("expected non-empty message")
	}
}

func TestKataKernelCheckFirecrackerHypervisor(t *testing.T) {
	dir := t.TempDir()

	kernelPath := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(kernelPath, fakeKernel("6.19.5"), 0o644); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(dir, "configuration.toml")
	config := `[hypervisor.firecracker]
kernel = "` + kernelPath + `"
`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt(configPath))
	result := chk.Check(context.Background())

	if result.Status != StatusHealthy {
		t.Fatalf("expected healthy, got %s: %s", result.Status, result.Message)
	}
	if result.Message == "" {
		t.Fatal("expected non-empty message")
	}
}

func TestKataKernelCheckNewerVersionHealthy(t *testing.T) {
	dir := t.TempDir()

	kernelPath := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(kernelPath, fakeKernel("6.20.0"), 0o644); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(dir, "configuration.toml")
	config := `[hypervisor.qemu]
kernel = "` + kernelPath + `"
`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt(configPath))
	result := chk.Check(context.Background())

	if result.Status != StatusHealthy {
		t.Fatalf("expected healthy for newer kernel, got %s: %s", result.Status, result.Message)
	}
}

func TestKataKernelCheckNoVersionInBinary(t *testing.T) {
	dir := t.TempDir()

	kernelPath := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(kernelPath, []byte("not-a-real-kernel"), 0o644); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(dir, "configuration.toml")
	config := `[hypervisor.qemu]
kernel = "` + kernelPath + `"
`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	chk := NewKataKernelCheck("6.19.5", 30*time.Second, kataConfigAt(configPath))
	result := chk.Check(context.Background())

	if result.Status != StatusDegraded {
		t.Fatalf("expected degraded, got %s: %s", result.Status, result.Message)
	}
}
