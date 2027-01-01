// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"math"
	"os"
	"path/filepath"
	"reflect"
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

var updateSpecs = flag.Bool("update-specs", false, "rewrite testdata/spec-*.json")

// vmSpec builds the spec of a VM as the service asks for it. Looking up a
// device on the host fails.
func vmSpec(t *testing.T, opts ...domain.CreateOpt) *specs.Spec {
	t.Helper()
	cfg := domain.CreateConfig{
		Hostname: "web", NetNSPath: "/run/netns/web", ResolvConfPath: "/run/nexus/web.conf",
		Env:    []string{"A=b"},
		Mounts: []domain.Mount{{HostPath: "/drives/data", ContainerPath: "/data"}},
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	noHost := func(path string) (string, int64, int64, error) {
		t.Errorf("looked up %s on the host", path)
		return "", 0, 0, os.ErrNotExist
	}
	specOpts, err := buildSpecOpts(ocispec.ImageConfig{Cmd: []string{"/bin/sh"}, Env: []string{"PATH=/bin"}}, "img", cfg, noHost)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := oci.GenerateSpecWithPlatform(namespaces.WithNamespace(context.Background(), "nexus"), nil, "linux/amd64",
		&containers.Container{ID: "vm1"}, specOpts...)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// A VM without nested_containers gets the spec it had before the option
// existed. The files were written by the code from before it, and change only
// when containerd's default spec does.
func TestSpecWithoutNestedContainersUnchanged(t *testing.T) {
	for name, opts := range map[string][]domain.CreateOpt{
		"plain": nil,
		"init":  {domain.WithInitScript("/tmp/init.sh")},
	} {
		spec := vmSpec(t, opts...)
		// containerd also masks each CPU's thermal_throttle directory, where the
		// host has one; the files hold the paths every host has.
		spec.Linux.MaskedPaths = slices.DeleteFunc(spec.Linux.MaskedPaths, func(p string) bool {
			return strings.HasSuffix(p, "/thermal_throttle")
		})
		got, err := json.MarshalIndent(spec, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, '\n')
		file := filepath.Join("testdata", "spec-"+name+".json")
		if *updateSpecs {
			if err := os.WriteFile(file, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: the spec changed:\n%s", name, got)
		}
	}
}

// Nested containers change exactly what they need, with and without init.
func TestSpecWithNestedContainers(t *testing.T) {
	isCgroup := func(m specs.Mount) bool { return m.Destination == "/sys/fs/cgroup" }
	for name, base := range map[string][]domain.CreateOpt{
		"plain": nil,
		"init":  {domain.WithInitScript("/tmp/init.sh")},
	} {
		want, got := vmSpec(t, base...), vmSpec(t, append(base, domain.WithNestedContainers())...)

		want.Process.NoNewPrivileges = false
		want.Linux.MaskedPaths, want.Linux.ReadonlyPaths = nil, nil
		for _, set := range []*[]string{&want.Process.Capabilities.Bounding, &want.Process.Capabilities.Effective, &want.Process.Capabilities.Permitted} {
			for _, c := range []string{"CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_RESOURCE"} {
				if !slices.Contains(*set, c) {
					*set = append(*set, c)
				}
			}
		}
		// The default spec has this one limit, so nothing else may appear.
		want.Process.Rlimits = []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE", Soft: 65536, Hard: 1048576}}
		if i := slices.IndexFunc(got.Mounts, isCgroup); i < 0 || got.Mounts[i].Type != "cgroup2" || !slices.Contains(got.Mounts[i].Options, "rw") {
			t.Errorf("%s: no writable cgroup2 mount: %+v", name, got.Mounts)
		} else if !slices.ContainsFunc(want.Mounts, isCgroup) {
			want.Mounts = append(want.Mounts, got.Mounts[i])
		}
		mode, root := os.FileMode(0o666), uint32(0)
		for path, minor := range map[string]int64{"/dev/fuse": 229, "/dev/net/tun": 200} {
			dev := specs.LinuxDevice{Path: path, Type: "c", Major: 10, Minor: minor, FileMode: &mode, UID: &root, GID: &root}
			if !slices.ContainsFunc(got.Linux.Devices, func(d specs.LinuxDevice) bool { return reflect.DeepEqual(d, dev) }) {
				t.Errorf("%s: no %s in %+v", name, path, got.Linux.Devices)
			}
			if !slices.ContainsFunc(got.Linux.Resources.Devices, func(d specs.LinuxDeviceCgroup) bool {
				return d.Allow && d.Type == "c" && d.Major != nil && *d.Major == 10 && d.Minor != nil && *d.Minor == minor && d.Access == "rwm"
			}) {
				t.Errorf("%s: %s is not allowed", name, path)
			}
		}
		if len(got.Linux.Devices) != 2 || len(got.Linux.Resources.Devices) != len(want.Linux.Resources.Devices)+2 {
			t.Errorf("%s: more devices than expected", name)
		}
		want.Linux.Devices, want.Linux.Resources.Devices = got.Linux.Devices, got.Linux.Resources.Devices
		if !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			t.Errorf("%s: spec differs in something else:\n got %s\nwant %s", name, g, w)
		}
	}
}

// Nested containers and unlimited locked memory each set their own limit.
func TestSpecWithNestedContainersAndMemlock(t *testing.T) {
	got := vmSpec(t, domain.WithNestedContainers(), domain.WithMemlockUnlimited()).Process.Rlimits
	want := []specs.POSIXRlimit{
		{Type: "RLIMIT_NOFILE", Soft: 65536, Hard: 1048576},
		{Type: "RLIMIT_MEMLOCK", Soft: math.MaxUint64, Hard: math.MaxUint64},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// The open files limit is replaced or added, and other limits stay.
func TestWithNestedRlimits(t *testing.T) {
	nofile := specs.POSIXRlimit{Type: "RLIMIT_NOFILE", Soft: 65536, Hard: 1048576}
	memlock := specs.POSIXRlimit{Type: "RLIMIT_MEMLOCK", Soft: 1, Hard: 2}
	for name, tc := range map[string]struct{ process, want *specs.Process }{
		"no process": {nil, &specs.Process{Rlimits: []specs.POSIXRlimit{nofile}}},
		"absent": {
			&specs.Process{Rlimits: []specs.POSIXRlimit{memlock}},
			&specs.Process{Rlimits: []specs.POSIXRlimit{memlock, nofile}},
		},
		"present": {
			&specs.Process{Rlimits: []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE", Soft: 1024, Hard: 1024}, memlock}},
			&specs.Process{Rlimits: []specs.POSIXRlimit{nofile, memlock}},
		},
	} {
		s := &specs.Spec{Process: tc.process}
		if err := withNestedRlimits(context.Background(), nil, nil, s); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(s.Process, tc.want) {
			t.Errorf("%s: got %+v, want %+v", name, s.Process, tc.want)
		}
	}
}

// The runtime refuses the option without Kata by itself, before it touches
// anything.
func TestNestedContainersRefusedWithoutKata(t *testing.T) {
	e := newRecreateEnv(t)
	for _, handler := range []string{"", "io.containerd.runc.v2", "io.kata.runc.v2"} {
		err := e.runtime.Recreate(context.Background(), "vm1", "img", handler, domain.WithNestedContainers())
		if !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%q: %v", handler, err)
		}
	}
	if e.leases.deleted || len(e.leases.resources) != 0 {
		t.Error("the container was touched")
	}
	if err := e.runtime.Recreate(context.Background(), "vm1", "img", "io.containerd.kata.v2", domain.WithNestedContainers()); err != nil {
		t.Fatal(err)
	}
	if e.spec(t).Process.NoNewPrivileges {
		t.Error("recreated without the option")
	}
}
