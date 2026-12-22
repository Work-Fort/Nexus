// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"
)

func TestHostShareSelect(t *testing.T) {
	exact := HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/s", AutoAttach: true}
	open := HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/s", AllowSubpaths: true}
	writable := open
	writable.Writable = true
	only := HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/s", SubpathsOnly: true}
	etc := HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/etc", AllowSubpaths: true}

	for _, tc := range []struct {
		name          string
		share         HostShare
		entry         string
		host, ctr     string // "" = ErrValidation
		wantsWritable bool
	}{
		{"root", exact, "s", "/srv/s", "/run/s", false},
		{"root beside subpaths", open, "s", "/srv/s", "/run/s", false},
		{"subpath", open, "s/a", "/srv/s/a", "/run/s/a", false},
		{"deep subpath", open, "s/a/b-1/C_2.x", "/srv/s/a/b-1/C_2.x", "/run/s/a/b-1/C_2.x", false},
		{"writable", writable, "s/a", "/srv/s/a", "/run/s/a", true},
		{"subpaths_only implies allow_subpaths", only, "s/a", "/srv/s/a", "/run/s/a", false},
		{"subpaths_only root", only, "s", "", "", false},
		{"not allowed", exact, "s/a", "", "", false},
		{"empty", open, "s/", "", "", false},
		{"dot", open, "s/.", "", "", false},
		{"dotdot", open, "s/..", "", "", false},
		{"inner dotdot", open, "s/a/../b", "", "", false},
		{"absolute", open, "s//etc", "", "", false},
		{"empty segment", open, "s/a//b", "", "", false},
		{"trailing slash", open, "s/a/", "", "", false},
		{"hidden", open, "s/.ssh", "", "", false},
		{"NUL", open, "s/a\x00b", "", "", false},
		{"newline", open, "s/a\n", "", "", false},
		{"space", open, "s/a b", "", "", false},
		{"reserved container path", etc, "s/resolv.conf", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.share.Select(tc.entry)
			if tc.host == "" {
				if !errors.Is(err, ErrValidation) {
					t.Fatalf("Select(%q) = %+v, %v; want ErrValidation", tc.entry, got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Name != tc.entry || got.HostPath != tc.host || got.ContainerPath != tc.ctr || got.Writable != tc.wantsWritable {
				t.Errorf("Select(%q) = %+v", tc.entry, got)
			}
		})
	}
}

func TestValidateHostShareSubpathOptions(t *testing.T) {
	share := func(auto, allow, only bool) HostShare {
		return HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/s", AutoAttach: auto, AllowSubpaths: allow, SubpathsOnly: only}
	}
	for _, ok := range []HostShare{share(false, true, false), share(true, true, false), share(false, true, true), share(false, false, true)} {
		if err := ValidateHostShare(ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	if err := ValidateHostShare(share(true, true, true)); !errors.Is(err, ErrValidation) {
		t.Errorf("subpaths_only with auto_attach: %v, want ErrValidation", err)
	}
}

func TestValidateHostShareRestricted(t *testing.T) {
	base := HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/s"}
	restricted := base
	restricted.Restricted = true
	if err := ValidateHostShare(restricted); err != nil {
		t.Errorf("restricted: %v", err)
	}
	restricted.SubpathsOnly = true
	if err := ValidateHostShare(restricted); err != nil {
		t.Errorf("restricted subpaths_only: %v", err)
	}
	both := base
	both.Restricted, both.AutoAttach = true, true
	if err := ValidateHostShare(both); !errors.Is(err, ErrValidation) {
		t.Errorf("restricted with auto_attach: %v, want ErrValidation", err)
	}
}

func TestSelectKeepsRestricted(t *testing.T) {
	s := HostShare{Name: "s", HostPath: "/srv/s", ContainerPath: "/run/s", AllowSubpaths: true, Restricted: true}
	for _, entry := range []string{"s", "s/a"} {
		got, err := s.Select(entry)
		if err != nil || !got.Restricted {
			t.Errorf("Select(%q) = %+v, %v; want restricted", entry, got, err)
		}
	}
}
