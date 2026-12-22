// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"slices"
	"testing"
)

func TestParseUIDGID(t *testing.T) {
	for _, ok := range []struct {
		in       string
		uid, gid uint32
	}{{"1000:1000", 1000, 1000}, {"0:0", 0, 0}, {"0:1000", 0, 1000}, {"4294967295:5", 4294967295, 5}} {
		uid, gid, err := ParseUIDGID(ok.in)
		if err != nil || uid != ok.uid || gid != ok.gid {
			t.Errorf("ParseUIDGID(%q) = %d, %d, %v", ok.in, uid, gid, err)
		}
	}
	for _, bad := range []string{"", "1000", "root", "root:root", "1000:wheel", ":1000", "1000:", "-1:0", "1:2:3", "4294967296:0", " 1000:1000"} {
		if _, _, err := ParseUIDGID(bad); !errors.Is(err, ErrValidation) {
			t.Errorf("ParseUIDGID(%q) err = %v, want ErrValidation", bad, err)
		}
	}
}

func TestContainerUserNormalize(t *testing.T) {
	got, err := ContainerUser{User: " 1000:1000 ", AdditionalGIDs: []uint32{44, 105, 44}, AllowRoot: true, AllowRootReason: "  why "}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got.User != "1000:1000" || got.AllowRootReason != "why" || !slices.Equal(got.AdditionalGIDs, []uint32{44, 105}) {
		t.Errorf("normalized = %+v", got)
	}
	if got, err := (ContainerUser{AdditionalGIDs: []uint32{}}).Normalize(); err != nil || got.AdditionalGIDs != nil {
		t.Errorf("empty gids = %v, %v; want nil", got.AdditionalGIDs, err)
	}
	for name, u := range map[string]ContainerUser{
		"root without reason": {AllowRoot: true},
		"root, blank reason":  {AllowRoot: true, AllowRootReason: " "},
		"reason without root": {AllowRootReason: "x"},
		"bare uid":            {User: "1000"},
		"too many gids":       {AdditionalGIDs: make([]uint32, 0)},
	} {
		if name == "too many gids" {
			for i := range MaxAdditionalGIDs + 1 {
				u.AdditionalGIDs = append(u.AdditionalGIDs, uint32(i))
			}
		}
		if _, err := u.Normalize(); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
}

func TestParseRootCheckMode(t *testing.T) {
	for in, want := range map[string]RootCheckMode{"": RootCheckWarn, "warn": RootCheckWarn, " Enforce ": RootCheckEnforce} {
		if got, err := ParseRootCheckMode(in); err != nil || got != want {
			t.Errorf("ParseRootCheckMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseRootCheckMode("strict"); !errors.Is(err, ErrValidation) {
		t.Errorf("ParseRootCheckMode(strict) err = %v, want ErrValidation", err)
	}
}
