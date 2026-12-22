// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"testing"

	"github.com/Work-Fort/Nexus/client"
)

func TestParseMemoryMiB(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"2", 2048, true},
		{"0", 0, true},
		{"768M", 768, true},
		{"768m", 768, true},
		{"768MiB", 768, true},
		{"768MB", 768, true},
		{"1.5G", 1536, true},
		{"2G", 2048, true},
		{"2GiB", 2048, true},
		{" 4 GiB ", 4096, true},
		{"1.5", 1536, true},
		{"0.0001G", 0, false},
		{"1.5M", 0, false},
		{"-1G", 0, false},
		{"", 0, false},
		{"lots", 0, false},
		{"1T", 0, false},
		{"NaN", 0, false},
	} {
		got, err := parseMemoryMiB(tc.in)
		if tc.ok != (err == nil) || (tc.ok && got != tc.want) {
			t.Errorf("parseMemoryMiB(%q) = %d, %v; want %d, ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestFormatMemoryMiB(t *testing.T) {
	for mib, want := range map[int]string{0: "no limit", 768: "768 MiB", 1024: "1 GiB", 1536: "1536 MiB", 4096: "4 GiB"} {
		if got := formatMemoryMiB(mib); got != want {
			t.Errorf("formatMemoryMiB(%d) = %q, want %q", mib, got, want)
		}
	}
}

func TestSetCreateMemory(t *testing.T) {
	var p client.CreateVMParams
	setCreateMemory(&p, 2048)
	if p.MemoryGiB != 2 || p.MemoryMiB != 0 {
		t.Errorf("2048 MiB -> %+v", p)
	}
	setCreateMemory(&p, 768)
	if p.MemoryGiB != 0 || p.MemoryMiB != 768 {
		t.Errorf("768 MiB -> %+v", p)
	}
}
