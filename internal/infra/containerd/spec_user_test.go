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
	check := &domain.RootPolicy{Enforce: true}
	warn := &domain.RootPolicy{}
	allow := &domain.RootPolicy{Allow: true, Reason: "systemd", Enforce: true}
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
		{name: "warn mode: image without USER runs", cfg: domain.CreateConfig{RootPolicy: warn}, uid: 0, gid: 0},
		{name: "warn mode: VM user 0:1000 runs", imgUser: "1000:1000", cfg: domain.CreateConfig{User: "0:1000", RootPolicy: warn}, uid: 0, gid: 1000, gids: []uint32{1000}},
		{name: "warn mode: bad VM user still refused", cfg: domain.CreateConfig{User: "app", RootPolicy: warn}, err: domain.ErrValidation},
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
	_, err := userSpec(t, "", domain.CreateConfig{RootPolicy: &domain.RootPolicy{Enforce: true}})
	for _, want := range []string{"allow_root", "allow_root_reason", "UID:GID"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %s", err, want)
		}
	}
}

// auditRoot logs where vm-root-check: enforce would have refused, and audits
// root by opt-in.
func TestAuditRoot(t *testing.T) {
	rootSpec := func(uid, gid uint32) *oci.Spec {
		return &oci.Spec{Process: &specs.Process{User: specs.User{UID: uid, GID: gid}}}
	}
	for _, tc := range []struct {
		name string
		rp   *domain.RootPolicy
		spec *oci.Spec
		want []string
		not  []string
	}{
		{name: "no policy", spec: rootSpec(0, 0), not: []string{"root"}},
		{name: "non-root", rp: &domain.RootPolicy{VMName: "web"}, spec: rootSpec(1000, 1000), not: []string{"root"}},
		{
			name: "root without opt-in", rp: &domain.RootPolicy{VMName: "web", Owner: "alice"}, spec: rootSpec(0, 0),
			want: []string{rootWarnMsg, "vm=vm1", "name=web", "owner=alice", "image=img", "user=0:0", rootCheckNoOptIn},
			not:  []string{"audit:"},
		},
		{
			name: "opt-in", rp: &domain.RootPolicy{Allow: true, Reason: "systemd", VMName: "web"}, spec: rootSpec(0, 0),
			want: []string{"audit: VM container runs as root by opt-in", "systemd"},
			not:  []string{rootWarnMsg},
		},
		{
			name: "opt-in not granted by policy", rp: &domain.RootPolicy{Allow: true, Reason: "systemd", PolicyDenied: true, VMName: "web"}, spec: rootSpec(0, 0),
			want: []string{rootWarnMsg, rootCheckPolicyDenied, "audit: VM container runs as root by opt-in"},
			not:  []string{rootCheckNoOptIn},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := captureLog(t)
			auditRoot("vm1", "img", domain.CreateConfig{RootPolicy: tc.rp}, tc.spec)
			got := out.String()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("log %q does not contain %q", got, w)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(got, n) {
					t.Errorf("log %q contains %q", got, n)
				}
			}
		})
	}
}

// Create (which an image update also uses) runs a root image under
// vm-root-check: warn and logs the warning; under enforce it refuses it.
func TestCreateRootCheckModes(t *testing.T) {
	const name = "create"
	t.Run(name+" warn", func(t *testing.T) {
		e := newRecreateEnvFor(t, name)
		out := captureLog(t)
		// The test image has no USER, so it runs as root.
		err := launches[name](e, runcRuntime, domain.WithRootPolicy(domain.RootPolicy{VMName: "web", Owner: "alice"}))
		if err != nil {
			t.Fatalf("warn mode refused a root image: %v", err)
		}
		got := out.String()
		for _, w := range []string{rootWarnMsg, "name=web", "owner=alice", "image=img", "user=0:0", rootCheckNoOptIn} {
			if !strings.Contains(got, w) {
				t.Errorf("log %q does not contain %q", got, w)
			}
		}
	})
	t.Run(name+" enforce", func(t *testing.T) {
		e := newRecreateEnvFor(t, name)
		err := launches[name](e, runcRuntime, domain.WithRootPolicy(domain.RootPolicy{Enforce: true}))
		if !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("err = %v, want ErrForbidden", err)
		}
	})
}
