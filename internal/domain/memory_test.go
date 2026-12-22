// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"
)

func TestMiBToGiBCeil(t *testing.T) {
	for _, tc := range []struct{ mib, want int }{
		{0, 0}, {-1, 0}, {1, 1}, {768, 1}, {1024, 1}, {1025, 2}, {1536, 2}, {2048, 2}, {2049, 3},
	} {
		if got := MiBToGiBCeil(tc.mib); got != tc.want {
			t.Errorf("MiBToGiBCeil(%d) = %d, want %d", tc.mib, got, tc.want)
		}
	}
}

func TestResolveMemoryMiB(t *testing.T) {
	p := func(n int) *int { return &n }
	for _, tc := range []struct {
		name     string
		mib, gib *int
		want     *int
		wantErr  bool
	}{
		{"neither", nil, nil, nil, false},
		{"mib", p(768), nil, p(768), false},
		{"gib", nil, p(2), p(2048), false},
		{"zero gib", nil, p(0), p(0), false},
		{"both agree", p(2048), p(2), p(2048), false},
		{"both disagree", p(768), p(1), nil, true},
		{"negative mib", p(-1), nil, nil, true},
		{"negative gib", nil, p(-1), nil, true},
		{"huge gib", nil, p(1 << 40), nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveMemoryMiB(tc.mib, tc.gib)
			if tc.wantErr {
				if !errors.Is(err, ErrValidation) {
					t.Fatalf("err = %v, want ErrValidation", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidateMemoryForRuntime(t *testing.T) {
	const kata, runc = "io.containerd.kata.v2", "io.containerd.runc.v2"
	for _, tc := range []struct {
		runtime string
		mib     int
		ok      bool
	}{
		{runc, 0, true}, {runc, 1, true}, {runc, 768, true},
		{kata, 0, true}, {kata, KataMinMemoryMiB - 1, false}, {kata, KataMinMemoryMiB, true}, {kata, 768, true},
		{runc, -1, false},
	} {
		err := ValidateMemoryForRuntime(tc.runtime, tc.mib)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrValidation)) {
			t.Errorf("ValidateMemoryForRuntime(%q, %d) = %v", tc.runtime, tc.mib, err)
		}
	}
}

func TestMemoryBytes(t *testing.T) {
	if got := MemoryBytes(768); got != 768<<20 {
		t.Fatalf("MemoryBytes(768) = %d", got)
	}
}
