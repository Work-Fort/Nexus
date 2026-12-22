// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"testing"
)

func TestNormalizeCgroupPath(t *testing.T) {
	cases := map[string]string{
		"nexus.slice":                      "nexus.slice",
		"/nexus.slice/":                    "nexus.slice",
		"/sys/fs/cgroup/nexus.slice/x":     "nexus.slice/x",
		"nexus-tools.slice":                "nexus.slice/nexus-tools.slice",
		"nexus.slice/nexus-tools.slice/a/": "nexus.slice/nexus-tools.slice/a",
	}
	for in, want := range cases {
		got, err := NormalizeCgroupPath(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeCgroupPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "/", "..", "../x", "a/../../b", "/sys/fs/cgroup"} {
		if _, err := NormalizeCgroupPath(bad); !errors.Is(err, ErrValidation) {
			t.Fatalf("NormalizeCgroupPath(%q) err = %v, want ErrValidation", bad, err)
		}
	}
}

func TestCheckWorkloadCgroupAllowed(t *testing.T) {
	allowed := []string{"nexus.slice", "/nexus.slice/nexus-tools.slice", "nexus-tools.slice", "/sys/fs/cgroup/nexus.slice/libpod-x.scope"}
	for _, p := range allowed {
		if err := CheckWorkloadCgroupAllowed(true, p, "tool", "t"); err != nil {
			t.Fatalf("%q refused: %v", p, err)
		}
	}
	refused := []string{"", "system.slice", "nexus.slicex", "/user.slice/nexus.slice", "machine.slice"}
	for _, p := range refused {
		err := CheckWorkloadCgroupAllowed(true, p, "tool", "t")
		if !errors.Is(err, ErrWorkloadOutsideMatchedCgroup) || !errors.Is(err, ErrValidation) {
			t.Fatalf("%q: err = %v, want refusal", p, err)
		}
	}
	if err := CheckWorkloadCgroupAllowed(false, "system.slice", "tool", "t"); err != nil {
		t.Fatalf("non-cloud node refused: %v", err)
	}
	if err := CheckWorkloadCgroupAllowedIn(true, "custom/w", []string{"custom"}, "engine", "e"); err != nil {
		t.Fatalf("custom matched cgroup refused: %v", err)
	}
}

func TestWorkloadCgroupsIncludeEngineSlice(t *testing.T) {
	got := WorkloadCgroups(1000)
	want := "user.slice/user-1000.slice/user@1000.service/nexus.slice"
	if len(got) != 2 || got[1] != want {
		t.Fatalf("got %v", got)
	}
	found, missing, err := SelectWorkloadCgroups(got, func(rel string) bool { return rel == want })
	if err != nil || len(found) != 1 || found[0] != want || len(missing) != 1 {
		t.Fatalf("found=%v missing=%v err=%v", found, missing, err)
	}
	if _, _, err := SelectWorkloadCgroups(got, func(string) bool { return false }); !errors.Is(err, ErrValidation) {
		t.Fatalf("none exist: %v", err)
	}
}
