// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func userSpec(t *testing.T, imgUser string, cfg domain.CreateConfig) (*specs.Spec, error) {
	t.Helper()
	opts, err := buildSpecOptsWithCDI(ocispec.ImageConfig{User: imgUser, Cmd: []string{"sh"}}, "example/img", cfg, nil, nil)
	if err != nil {
		return nil, err
	}
	spec := &specs.Spec{}
	ctx := namespaces.WithNamespace(context.Background(), "nexus")
	if err := oci.ApplyOpts(ctx, nil, &containers.Container{ID: "vm"}, spec, opts...); err != nil {
		t.Fatalf("ApplyOpts: %v", err)
	}
	return spec, nil
}

func TestBuildSpecOpts_User(t *testing.T) {
	t.Parallel()
	check := &domain.RootPolicy{}
	allow := &domain.RootPolicy{Allow: true, Reason: "systemd"}
	for _, tc := range []struct {
		name     string
		imgUser  string
		cfg      domain.CreateConfig
		uid, gid uint32
		gids     []uint32
		err      error
	}{
		{name: "image without USER, no check", uid: 0, gid: 0},
		{name: "image USER", imgUser: "1000:1001", uid: 1000, gid: 1001, gids: []uint32{1001}},
		{name: "image bare uid", imgUser: "1000", uid: 1000, gid: 0, gids: []uint32{0}},
		{name: "VM user replaces image USER", imgUser: "0:0", cfg: domain.CreateConfig{User: "1000:1000", RootPolicy: check}, uid: 1000, gid: 1000, gids: []uint32{1000}},
		{name: "VM user replaces a named image USER", imgUser: "app", cfg: domain.CreateConfig{User: "1000:1000", RootPolicy: check}, uid: 1000, gid: 1000, gids: []uint32{1000}},
		{name: "additional gids", imgUser: "1000:1000", cfg: domain.CreateConfig{AdditionalGIDs: []uint32{44, 105, 1000}, RootPolicy: check}, uid: 1000, gid: 1000, gids: []uint32{1000, 44, 105}},
		{name: "image without USER refused", cfg: domain.CreateConfig{RootPolicy: check}, err: domain.ErrForbidden},
		{name: "image USER 0 refused", imgUser: "0", cfg: domain.CreateConfig{RootPolicy: check}, err: domain.ErrForbidden},
		{name: "image USER 0:0 refused", imgUser: "0:0", cfg: domain.CreateConfig{RootPolicy: check}, err: domain.ErrForbidden},
		{name: "VM user 0:1000 refused", imgUser: "1000:1000", cfg: domain.CreateConfig{User: "0:1000", RootPolicy: check}, err: domain.ErrForbidden},
		{name: "root allowed", cfg: domain.CreateConfig{RootPolicy: allow, AdditionalGIDs: []uint32{44}}, uid: 0, gid: 0, gids: []uint32{44}},
		{name: "root 0:1000 allowed", cfg: domain.CreateConfig{User: "0:1000", RootPolicy: allow}, uid: 0, gid: 1000, gids: []uint32{1000}},
		{name: "named image USER", imgUser: "app", err: errors.New("non-numeric")},
		{name: "bad VM user", cfg: domain.CreateConfig{User: "1000"}, err: domain.ErrValidation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := userSpec(t, tc.imgUser, tc.cfg)
			if tc.err != nil {
				if err == nil || (!errors.Is(err, tc.err) && !strings.Contains(err.Error(), tc.err.Error())) {
					t.Fatalf("err = %v, want %v", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			u := spec.Process.User
			if u.UID != tc.uid || u.GID != tc.gid || !slices.Equal(u.AdditionalGids, tc.gids) {
				t.Errorf("user = %d:%d %v, want %d:%d %v", u.UID, u.GID, u.AdditionalGids, tc.uid, tc.gid, tc.gids)
			}
		})
	}
}

func TestBuildSpecOpts_RootRefusalSaysHow(t *testing.T) {
	t.Parallel()
	_, err := userSpec(t, "", domain.CreateConfig{RootPolicy: &domain.RootPolicy{}})
	for _, want := range []string{"allow_root", "allow_root_reason", "UID:GID"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %s", err, want)
		}
	}
}
