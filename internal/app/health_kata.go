// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// linuxVersionRe matches the "Linux version X.Y.Z" string embedded in kernel binaries.
var linuxVersionRe = regexp.MustCompile(`Linux version (\S+)`)

// KataConfigFunc returns the Kata configuration in use: the path of its file,
// and its settings.
type KataConfigFunc func(ctx context.Context) (path string, settings map[string]any, err error)

// KataKernelCheck validates that a Kata Containers kernel is present and
// matches the expected Anvil version.
type KataKernelCheck struct {
	expectedVersion string
	interval        time.Duration
	config          KataConfigFunc
}

// NewKataKernelCheck returns a health check that verifies the kernel in the
// Kata configuration that config finds.
func NewKataKernelCheck(expectedVersion string, interval time.Duration, config KataConfigFunc) *KataKernelCheck {
	return &KataKernelCheck{expectedVersion: expectedVersion, interval: interval, config: config}
}

// Name returns the health check identifier.
func (k *KataKernelCheck) Name() string { return "kata-kernel" }

// Interval returns how often the check should run.
func (k *KataKernelCheck) Interval() time.Duration { return k.interval }

// Check inspects the Kata configuration to verify the kernel is present and
// matches the expected version.
func (k *KataKernelCheck) Check(ctx context.Context) CheckResult {
	configPath, settings, err := k.config(ctx)
	if err != nil {
		return CheckResult{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("cannot tell which Kata configuration is in use: %v", err),
		}
	}
	kernelPath := kataKernel(settings)
	if kernelPath == "" {
		return CheckResult{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("no kernel path configured in %s", configPath),
		}
	}

	// Read the kernel binary and extract the embedded version string.
	data, err := os.ReadFile(kernelPath)
	if err != nil {
		return CheckResult{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("kernel not found: %s", kernelPath),
		}
	}

	match := linuxVersionRe.FindSubmatch(data)
	if match == nil {
		return CheckResult{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("could not extract version from kernel %s", kernelPath),
		}
	}

	foundVersion := string(match[1])
	if !versionAtLeast(foundVersion, k.expectedVersion) {
		return CheckResult{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("kernel %s has version %s, minimum required %s", kernelPath, foundVersion, k.expectedVersion),
		}
	}

	return CheckResult{
		Status:  StatusHealthy,
		Message: fmt.Sprintf("Anvil kernel %s (%s)", kernelPath, foundVersion),
	}
}

// kataKernel returns the kernel of the hypervisor that Kata uses. The Rust shim
// is told which one that is. Kata's configurations for the Go shim have only one.
func kataKernel(settings map[string]any) string {
	hypervisors, _ := settings["hypervisor"].(map[string]any)
	kernel := func(name string) string {
		h, _ := hypervisors[name].(map[string]any)
		path, _ := h["kernel"].(string)
		return path
	}
	runtime, _ := settings["runtime"].(map[string]any)
	if name, _ := runtime["hypervisor_name"].(string); name != "" {
		return kernel(name)
	}
	names := slices.Sorted(maps.Keys(hypervisors))
	for _, name := range append([]string{"qemu", "firecracker"}, names...) {
		if path := kernel(name); path != "" {
			return path
		}
	}
	return ""
}

// versionAtLeast returns true if version >= minimum, comparing numeric
// components (e.g. "6.19.7" >= "6.19.6"). Suffixes like "-anvil" are
// stripped before comparison.
func versionAtLeast(version, minimum string) bool {
	parse := func(s string) []int {
		// Strip any suffix after the numeric part (e.g. "6.19.6-anvil" → "6.19.6").
		if idx := strings.IndexFunc(s, func(r rune) bool {
			return r != '.' && (r < '0' || r > '9')
		}); idx > 0 {
			s = s[:idx]
		}
		var parts []int
		for _, p := range strings.Split(s, ".") {
			n, _ := strconv.Atoi(p)
			parts = append(parts, n)
		}
		return parts
	}

	v := parse(version)
	m := parse(minimum)

	for i := 0; i < len(m); i++ {
		vi := 0
		if i < len(v) {
			vi = v[i]
		}
		if vi < m[i] {
			return false
		}
		if vi > m[i] {
			return true
		}
	}
	return true
}
