// SPDX-License-Identifier: Apache-2.0
package app

import (
	"os"
	"testing"
)

func TestIsGPUDevicePathFollowsLinks(t *testing.T) {
	links := map[string]string{
		"/dev/char/226:128": "/dev/dri/renderD128",
		"/dev/my-gpu":       "/dev/nvidia0",
		"/dev/char/1:3":     "/dev/null",
	}
	real := evalSymlinks
	t.Cleanup(func() { evalSymlinks = real })
	evalSymlinks = func(p string) (string, error) {
		if target, ok := links[p]; ok {
			return target, nil
		}
		return "", os.ErrNotExist
	}
	for path, want := range map[string]bool{
		"/dev/char/226:128":        true,
		"/dev/my-gpu":              true,
		"/dev/char/1:3":            false,
		"/dev/../dev/kfd":          true,
		"/dev/null":                false,
		"vendor.example/gpu=0":     true,
		"vendor.example/npu=0":     false,
		" /dev/dri/renderD128 \n ": true,
	} {
		if got := isGPUDevicePath(path); got != want {
			t.Errorf("isGPUDevicePath(%q) = %v, want %v", path, got, want)
		}
	}
}
