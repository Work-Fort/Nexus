// SPDX-License-Identifier: Apache-2.0
package domain

import "testing"

func TestParseCDIDevice(t *testing.T) {
	t.Parallel()
	valid := []struct {
		in     string
		vendor string
		class  string
		device string
	}{
		{"nvidia.com/gpu=all", "nvidia.com", "gpu", "all"},
		{"nvidia.com/gpu=0", "nvidia.com", "gpu", "0"},
		{"nvidia.com/gpu=GPU-1234abcd", "nvidia.com", "gpu", "GPU-1234abcd"},
		{"vendor.io/gpu_mig=0.1", "vendor.io", "gpu_mig", "0.1"},
	}
	for _, tc := range valid {
		v, c, d, ok := ParseCDIDevice(tc.in)
		if !ok || v != tc.vendor || c != tc.class || d != tc.device {
			t.Errorf("ParseCDIDevice(%q) = (%q,%q,%q,%v), want (%q,%q,%q,true)", tc.in, v, c, d, ok, tc.vendor, tc.class, tc.device)
		}
		if !IsCDIDevice(tc.in) {
			t.Errorf("IsCDIDevice(%q) = false, want true", tc.in)
		}
	}

	invalid := []string{
		"",
		"/dev/kfd",
		"/dev/nvidia0:/dev/nvidia0:rwm",
		"nvidia.com/gpu=all:rwm",
		"nvidia.com/gpu",
		"nvidia/gpu=all",
		"nvidia.com/gpu=",
		"=all",
		"nvidia.com/gpu=all=1",
		"nvidia.com/a/b=all",
		"1nvidia.com/gpu=all",
		"nvidia.com/gpu = all",
	}
	for _, in := range invalid {
		if IsCDIDevice(in) {
			t.Errorf("IsCDIDevice(%q) = true, want false", in)
		}
	}
}
