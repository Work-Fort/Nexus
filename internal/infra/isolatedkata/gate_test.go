// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// verifyMounts is a Config.Verify that checks the proofs the launcher derived against a sandbox
// whose virtiofsd has the given mounts beneath its read-only share.
func verifyMounts(t *testing.T, mounts func(out string) string, out *string) func(isolatedverify.Expect) (isolatedverify.Result, error) {
	return func(e isolatedverify.Expect) (isolatedverify.Result, error) {
		root := t.TempDir()
		for name, data := range map[string]string{
			"1/mountinfo": "1 0 8:1 / / rw - ext4 src rw\n2 1 0:5 / /run rw - tmpfs tmpfs rw\n", "7/stat": "7 (virtiofsd) S 1" + strings.Repeat(" 0", 17) + " 70 0\n", "7/cmdline": "virtiofsd\x00--shared-dir\x00/run/kata/ro\x00",
			"7/mountinfo": "30 1 0:5 /kata/ro / ro - tmpfs tmpfs rw\n" + mounts(*out),
		} {
			p := filepath.Join(root, name)
			if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(data), 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		for pid, ns := range map[string]string{"1": "net:[1]", "7": "net:[3]"} {
			if err := errors.Join(os.MkdirAll(filepath.Join(root, pid, "ns"), 0o755), os.MkdirAll(filepath.Join(root, pid, "fd"), 0o755),
				os.Symlink("/dev/null", filepath.Join(root, pid, "fd", "0")), os.Symlink(ns, filepath.Join(root, pid, "ns", "net"))); err != nil {
				t.Fatal(err)
			}
		}
		o := e.VirtiofsOpts
		o.SocketDomain, o.ExportNSPID = nil, 0
		if _, err := vsockproof.VerifyVirtiofsExportsWith(root, 7, e.VirtiofsExports, o); err != nil {
			return isolatedverify.Result{}, err
		}
		return passVerify(e)
	}
}

// The sandbox gets the read-only gate mount, never the host's gate path, and the workload is
// released only if virtiofsd's mounts are exactly the three expected ones.
func TestGateMountRefusalNeverReleases(t *testing.T) {
	const snaps = isolatedproto.SnapshotDir
	rootfs := "31 30 0:61 / /passthrough/nexus-iso-g-1/rootfs rw - overlay overlay rw,lowerdir=" + snaps + "/2/fs:" + snaps + "/1/fs,upperdir=" +
		snaps + "/3/fs,workdir=" + snaps + "/3/work\n"
	gate := func(src, opts string) string {
		return "32 30 8:1 " + src + " /passthrough/sandbox-0a1b2c3d-nexus-isolated-gate " + opts + " - ext4 src rw\n"
	}
	outMount := func(out string) string {
		return "33 30 8:1 " + out + " /passthrough/sandbox-4e5f6a7b-out rw - ext4 src rw\n"
	}
	const pinned = "/usr/lib/nexus/nexus-isolated-gate"
	for name, c := range map[string]struct {
		mounts func(out string) string
		ok     bool
	}{
		"exact":         {func(o string) string { return rootfs + gate(pinned, "ro") + outMount(o) }, true},
		"writable gate": {func(o string) string { return rootfs + gate(pinned, "rw") + outMount(o) }, false},
		"writable private copy": {func(o string) string {
			return rootfs + gate(filepath.Dir(o)+"/gate/nexus-isolated-gate", "rw") + outMount(o)
		}, false},
		"other generation's output": {func(o string) string {
			return rootfs + gate(pinned, "ro") + outMount(strings.Replace(o, "/g-1/", "/g-2/", 1))
		}, false},
		"other upper": {func(o string) string {
			return strings.ReplaceAll(rootfs, "/3/", "/9/") + gate(pinned, "ro") + outMount(o)
		}, false},
		"extra mount": {func(o string) string {
			return rootfs + gate(pinned, "ro") + outMount(o) + "34 30 8:1 /etc /passthrough/sandbox-00000000-etc ro - ext4 src rw\n"
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var out string
			l, rt, ns := newTest(t, "qemu", verifyMounts(t, c.mounts, &out))
			sb, err := l.Launch(ctx, "job-1", "g-1", step, "tok")
			if err != nil {
				t.Fatal(err)
			}
			if got := rt.specs[0].GateHostPath; got != fakeGatePath("g-1") || !reflect.DeepEqual(ns.gates, []string{pinned}) {
				t.Fatalf("sandbox got gate %s, bound from %v", got, ns.gates)
			}
			out = rt.specs[0].OutputHostDir
			if err := sb.Release(ctx, "tok"); !errors.Is(err, ErrNotVerified) {
				t.Fatalf("release before verify: %v", err)
			}
			_, _, err = sb.Verify(ctx)
			if (err == nil) != c.ok || !c.ok && !errors.Is(err, vsockproof.ErrRefused) {
				t.Fatalf("verify: %v", err)
			}
			if err := sb.Release(ctx, "tok"); (err == nil) != c.ok {
				t.Fatalf("release: %v", err)
			}
			if sent := rt.tasks[0].stdin.Len() != 0; sent != c.ok {
				t.Fatalf("release token sent: %t", sent)
			}
		})
	}
}

func TestNoSandboxWithoutReadOnlyGate(t *testing.T) {
	l, rt, ns := newTest(t, "qemu", passVerify)
	ns.gateErr = errors.New("no mount")
	if _, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok"); !errors.Is(err, ns.gateErr) || len(rt.specs) != 0 {
		t.Fatalf("%v, started %d", err, len(rt.specs))
	}
}

// Without containerd's metadata, or once the output directory is another one, nothing is verified.
func TestVerifyNeedsRootfsAndOutput(t *testing.T) {
	for name, breakIt := range map[string]func(rt *fakeRuntime) error{
		"no snapshot metadata": func(rt *fakeRuntime) error { rt.layersErr = errors.New("no snapshot"); return nil },
		"output replaced": func(rt *fakeRuntime) error {
			out := rt.specs[0].OutputHostDir
			// The old directory still exists, so the new one cannot reuse its inode.
			return errors.Join(os.Rename(out, out+"-old"), os.Mkdir(out, 0o700))
		},
		"output removed": func(rt *fakeRuntime) error { return os.Remove(rt.specs[0].OutputHostDir) },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			l, rt, _ := newTest(t, "qemu", passVerify)
			sb, err := l.Launch(ctx, "job-1", "g-1", step, "tok")
			if err := errors.Join(err, breakIt(rt)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := sb.Verify(ctx); err == nil {
				t.Fatal("verified")
			}
			if err := sb.Release(ctx, "tok"); !errors.Is(err, ErrNotVerified) || rt.tasks[0].stdin.Len() != 0 {
				t.Fatal(err)
			}
		})
	}
}

func TestOverlayLayers(t *testing.T) {
	const d = isolatedproto.SnapshotDir
	overlay := func(opts ...string) []mount.Mount { return []mount.Mount{{Type: "overlay", Options: opts}} }
	up, work, low := "upperdir="+d+"/3/fs", "workdir="+d+"/3/work", "lowerdir="+d+"/2/fs:"+d+"/1/fs"
	if got, err := overlayLayers(overlay("index=off", work, up, low)); err != nil || !reflect.DeepEqual(got, testLayers) {
		t.Fatalf("%+v, %v", got, err)
	}
	for name, ms := range map[string][]mount.Mount{
		"none": nil, "bind": {{Type: "bind", Source: d + "/3/fs"}}, "two": append(overlay(work, up, low), overlay(work, up, low)...),
		"no upper": overlay(work, low), "no work": overlay(up, low), "no lower": overlay(work, up),
		"other work":        overlay("workdir="+d+"/4/work", up, low),
		"other containerd":  overlay(work, up, "lowerdir=/srv/containerd/snapshots/2/fs"),
		"outside among two": overlay(work, up, "lowerdir=/etc:"+d+"/1/fs"),
		"traversal":         overlay(work, "upperdir="+d+"/../3/fs", low),
	} {
		if got, err := overlayLayers(ms); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
