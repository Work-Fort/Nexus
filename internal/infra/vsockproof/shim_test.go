// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const testShimExe = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"

func TestTraceLineage(t *testing.T) {
	v := analyze(t, traceYGood)
	for _, pid := range []int{100, 101, 102, 103, 110, 111} {
		if !v.InTracedTree(pid) {
			t.Errorf("pid %d not in traced tree", pid)
		}
	}
	for _, pid := range []int{0, 99, 938501} {
		if v.InTracedTree(pid) {
			t.Errorf("pid %d in traced tree", pid)
		}
	}
	if v.IsPrivate(102) || !v.IsPrivate(110) || !v.IsPrivate(111) {
		t.Errorf("private: 102=%t 110=%t 111=%t", v.IsPrivate(102), v.IsPrivate(110), v.IsPrivate(111))
	}
	for _, c := range []struct {
		child, anc int
		want       bool
	}{
		{102, 100, true}, {103, 100, true}, {103, 102, true}, {110, 100, true}, {111, 100, true},
		{100, 100, false}, {100, 102, false}, {110, 102, false}, {102, 938501, false}, {938501, 100, false},
	} {
		if got := v.DescendsFrom(c.child, c.anc); got != c.want {
			t.Errorf("DescendsFrom(%d, %d) = %t, want %t", c.child, c.anc, got, c.want)
		}
	}
}

// shimProc writes a fake /proc with strace (400) -> shim (500) -> QEMU
// (600) and virtiofsd (700) -> its sandbox child (701), plus an unrelated
// process (800).
func shimProc(t *testing.T) (root, pidFile string) {
	t.Helper()
	root = t.TempDir()
	for pid, p := range map[int]struct {
		ppid int
		exe  string
	}{
		400: {1, "/usr/bin/strace"},
		500: {400, testShimExe},
		600: {500, "/opt/kata/bin/qemu-system-x86_64"},
		700: {500, "/opt/kata/libexec/virtiofsd"},
		701: {700, "/opt/kata/libexec/virtiofsd"},
		800: {1, testShimExe},
	} {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		status := "Name:\tx\nPid:\t" + strconv.Itoa(pid) + "\nPPid:\t" + strconv.Itoa(p.ppid) + "\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p.exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	pidFile = filepath.Join(t.TempDir(), "shim.pid")
	if err := os.WriteFile(pidFile, []byte("500"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, pidFile
}

func TestVerifyShimProcess(t *testing.T) {
	root, pidFile := shimProc(t)
	good := ShimProcessOptions{ShimPIDFile: pidFile, ExpectedExe: testShimExe, ChildPIDs: []int{600, 700, 701}}
	for name, o := range map[string]ShimProcessOptions{
		"pid file":         good,
		"pid file and pid": {ShimPID: 500, ShimPIDFile: pidFile, ExpectedExe: testShimExe, ChildPIDs: []int{600, 701}},
		"pid only":         {ShimPID: 500, ExpectedExe: testShimExe, ChildPIDs: []int{600}},
	} {
		if pid, err := VerifyShimProcess(root, o); err != nil || pid != 500 {
			t.Errorf("%s: got %d, %v", name, pid, err)
		}
	}

	bad := func(edit func(*ShimProcessOptions)) ShimProcessOptions {
		o := good
		o.ChildPIDs = append([]int(nil), good.ChildPIDs...)
		edit(&o)
		return o
	}
	junkFile := filepath.Join(t.TempDir(), "junk")
	if err := os.WriteFile(junkFile, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]ShimProcessOptions{
		"strace pid":             {ShimPID: 400, ExpectedExe: testShimExe, ChildPIDs: []int{600}},
		"unrelated shim-like":    {ShimPID: 800, ExpectedExe: testShimExe, ChildPIDs: []int{600}},
		"pid file mismatch":      bad(func(o *ShimProcessOptions) { o.ShimPID = 800 }),
		"export-ns pid mismatch": bad(func(o *ShimProcessOptions) { o.ShimPID = 400 }),
		"missing pid file":       bad(func(o *ShimProcessOptions) { o.ShimPIDFile = filepath.Join(t.TempDir(), "none") }),
		"junk pid file":          bad(func(o *ShimProcessOptions) { o.ShimPIDFile = junkFile }),
		"no pid":                 {ExpectedExe: testShimExe},
		"pid 1":                  {ShimPID: 1},
		"wrong exe":              bad(func(o *ShimProcessOptions) { o.ExpectedExe = "/usr/bin/other" }),
		"unrelated child":        bad(func(o *ShimProcessOptions) { o.ChildPIDs = append(o.ChildPIDs, 800) }),
		"child is the shim":      bad(func(o *ShimProcessOptions) { o.ChildPIDs = []int{500} }),
		"missing child":          bad(func(o *ShimProcessOptions) { o.ChildPIDs = []int{999} }),
	} {
		if _, err := VerifyShimProcess(root, o); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestParseExportSpec(t *testing.T) {
	for s, want := range map[string]ExportSpec{
		"/run/s/abc/ro":                  {"/run/s/abc/ro", "/run/s/abc/ro", false},
		"/run/s/abc/ro:ro":               {"/run/s/abc/ro", "/run/s/abc/ro", true},
		"/run/s/abc/ro=/run/s/abc/rw":    {"/run/s/abc/ro", "/run/s/abc/rw", false},
		"/run/s/abc/ro=/run/s/abc/rw:ro": {"/run/s/abc/ro", "/run/s/abc/rw", true},
	} {
		got, err := ParseExportSpec(s)
		if err != nil || got != want {
			t.Errorf("%q: got %+v, %v", s, got, err)
		}
	}
	for _, s := range []string{
		"", ":ro", "/", "/:ro", "rel", "/a/", "/a/../b",
		"/d=", "/d=:ro", "/d=/:ro", "/d=../x:ro", "/d=x:ro", "/d=/a/../b:ro", "=/b:ro", "/d=/b=/c:ro",
	} {
		if _, err := ParseExportSpec(s); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: got %v", s, err)
		}
	}
}

// TestVerifyVirtiofsExportsKataSplit models Kata runtime-rs: the shim
// unshares a private mount namespace (MS_SLAVE) and bind-mounts
// .../sandboxes/abc/rw onto .../ro there, so /proc/1/mountinfo has only
// /run while /proc/<shim>/mountinfo holds the ro bind; virtiofsd shares
// .../ro and is pivoted onto .../rw read-only with the task's overlay nested.
func TestVerifyVirtiofsExportsKataSplit(t *testing.T) {
	const (
		base    = "/run/kata-containers/shared/sandboxes/abc"
		sub     = "/kata-containers/shared/sandboxes/abc"
		other   = "/kata-containers/shared/sandboxes/other"
		point   = "/abc-rootfs"
		snaps   = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
		shimPID = 500
	)
	export := base + "/ro=" + base + "/rw:ro"
	hostMI := "1 0 8:1 / / rw - ext4 src rw\n2 1 0:5 / /run rw shared:2 - tmpfs tmpfs rw\n"
	shimBind := func(root, point, opts string) string {
		return "40 2 0:5 " + root + " " + point + " " + opts + " master:2 - tmpfs tmpfs rw\n"
	}
	goodShim := hostMI + shimBind(sub+"/rw", base+"/ro", "ro,nosuid")
	vfsRoot := func(root, opts string) string { return "30 1 0:5 " + root + " / " + opts + " - tmpfs tmpfs rw\n" }
	overlay := "32 30 0:61 / " + point + " rw - overlay overlay rw,lowerdir=" + snaps + "/2/fs:" + snaps + "/1/fs,upperdir=" + snaps + "/3/fs,workdir=" + snaps + "/3/work\n"
	proc := "31 30 0:20 / /proc rw - proc proc rw\n"
	goodVFS := vfsRoot(sub+"/rw", "ro,nosuid") + proc + overlay
	nested := []ExpectedNestedMount{{Point: point, FSType: "overlay", SnapshotDir: snaps, Upper: "3", Lowers: []string{"2", "1"}}}

	var binds []ExpectedBindMount
	verify := func(shimMI, vfsMI string, nsPID int, expected ...string) error {
		f := virtiofsFake{
			args:          []string{"virtiofsd", "--shared-dir", base + "/ro"},
			mountinfo:     vfsMI,
			netns:         "net:[4026532999]",
			hostMountinfo: hostMI,
		}
		root := f.root(t)
		dir := filepath.Join(root, strconv.Itoa(shimPID))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mountinfo"), []byte(shimMI), 0o644); err != nil {
			t.Fatal(err)
		}
		if expected == nil {
			expected = []string{export}
		}
		ex, err := VerifyVirtiofsExportsWith(root, hostPID, expected, VirtiofsOptions{Nested: nested, Binds: binds, ExportNSPID: nsPID})
		if err == nil && ex.RootExport != base+"/ro" {
			t.Errorf("root export %q", ex.RootExport)
		}
		return err
	}

	if err := verify(goodShim, goodVFS, shimPID); err != nil {
		t.Fatalf("kata runtime-rs split: %v", err)
	}
	// The pre-fix verifier: DIR resolved via /proc/1/mountinfo only.
	if err := verify(goodShim, goodVFS, 0, base+"/ro:ro"); !errors.Is(err, ErrRefused) {
		t.Errorf("unsplit export: got %v", err)
	}

	// The live layout: the overlay rootfs, a writable output bind and a read-only gate bind.
	const (
		gateSrc = "/usr/bin/nexus-isolated-gate"
		outSrc  = "/var/lib/nexus/isolated-scratch/g-1/out"
		gateAt  = "/passthrough/sandbox-0a1b2c3d-nexus-isolated-gate"
		outAt   = "/passthrough/sandbox-4e5f6a7b-out"
	)
	bind := func(root, point, opts string) string {
		return "33 30 8:1 " + root + " " + point + " " + opts + " - ext4 src rw\n"
	}
	binds = []ExpectedBindMount{{Source: gateSrc, ReadOnly: true}, {Source: outSrc}}
	gate, out := bind(gateSrc, gateAt, "ro,nosuid,nodev"), bind(outSrc, outAt, "rw,relatime")
	if err := verify(goodShim, goodVFS+gate+out, shimPID); err != nil {
		t.Fatalf("three mounts: %v", err)
	}
	for name, vfs := range map[string]string{
		"writable gate":               goodVFS + bind(gateSrc, gateAt, "rw,nosuid,nodev") + out,
		"writable private copy":       goodVFS + bind("/var/lib/nexus/isolated-scratch/g-1/gate/nexus-isolated-gate", gateAt, "rw") + out,
		"read-only copy":              goodVFS + bind("/tmp/nexus-isolated-gate", gateAt, "ro") + out,
		"replaced gate":               goodVFS + bind(gateSrc+"//deleted", gateAt, "ro") + out,
		"gate on another device":      goodVFS + strings.Replace(gate, " 8:1 ", " 8:2 ", 1) + out,
		"writable alias":              goodVFS + gate + out + bind(gateSrc, "/alias", "rw"),
		"read-only alias":             goodVFS + gate + out + bind(gateSrc, "/alias", "ro"),
		"writable alias of its dir":   goodVFS + gate + out + bind("/usr/bin", "/alias", "rw"),
		"duplicate gate":              goodVFS + gate + out + strings.Replace(gate, "0a1b2c3d", "00000000", 1),
		"stacked gate":                goodVFS + gate + gate + out,
		"no gate":                     goodVFS + out,
		"out of another generation":   goodVFS + gate + bind("/var/lib/nexus/isolated-scratch/g-2/out", outAt, "rw"),
		"out by suffix only":          goodVFS + gate + bind("/etc/out", outAt, "rw"),
		"out is its parent":           goodVFS + gate + bind("/var/lib/nexus/isolated-scratch/g-1", outAt, "rw"),
		"read-only out":               goodVFS + gate + bind(outSrc, outAt, "ro"),
		"stacked out":                 goodVFS + gate + out + out,
		"no out":                      goodVFS + gate,
		"swapped backings":            goodVFS + bind(outSrc, gateAt, "ro") + bind(gateSrc, outAt, "rw"),
		"gate outside passthrough":    goodVFS + bind(gateSrc, "/sandbox-0a1b2c3d-nexus-isolated-gate", "ro") + out,
		"gate at another name":        goodVFS + bind(gateSrc, "/passthrough/nexus-isolated-gate", "ro") + out,
		"mount beneath out":           goodVFS + gate + out + bind(outSrc+"/x", outAt+"/x", "rw"),
		"extra read-only share child": goodVFS + gate + out + "34 30 0:5 " + sub + "/rw/x /x ro - tmpfs tmpfs rw\n",
		"no rootfs":                   vfsRoot(sub+"/rw", "ro,nosuid") + proc + gate + out,
		"stacked rootfs":              goodVFS + overlay + gate + out,
	} {
		if err := verify(goodShim, vfs, shimPID); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		} else if strings.Contains(err.Error(), "/var/") || strings.Contains(err.Error(), "passthrough") {
			t.Errorf("%s: host path leaked: %v", name, err)
		}
	}
	// The rules hold for the configuration too: an output directory that holds the gate is an alias.
	for name, bs := range map[string][]ExpectedBindMount{
		"out holds the gate": {{Source: gateSrc, ReadOnly: true}, {Source: "/usr/bin"}},
		"same name twice":    {{Source: gateSrc, ReadOnly: true}, {Source: "/x/nexus-isolated-gate"}},
		"relative source":    {{Source: "out"}},
		"root source":        {{Source: "/"}},
		"whole mount":        {{Source: gateSrc, ReadOnly: true}, {Source: "/run"}},
	} {
		binds = bs
		if err := verify(goodShim, goodVFS+gate+bind("/usr/bin", "/passthrough/sandbox-4e5f6a7b-bin", "rw"), shimPID); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	binds = nil

	for name, c := range map[string]struct {
		shim, vfs string
		nsPID     int
		expected  []string
	}{
		"split without export ns pid":  {goodShim, goodVFS, 0, nil},
		"sibling backing in shim":      {hostMI + shimBind(other+"/rw", base+"/ro", "ro"), goodVFS, shimPID, nil},
		"sibling backing in virtiofsd": {goodShim, vfsRoot(other+"/rw", "ro") + proc + overlay, shimPID, nil},
		"writable bind in shim":        {hostMI + shimBind(sub+"/rw", base+"/ro", "rw"), goodVFS, shimPID, nil},
		"writable virtiofsd root":      {goodShim, vfsRoot(sub+"/rw", "rw") + proc + overlay, shimPID, nil},
		"host /etc at DIR in shim":     {hostMI + "41 1 8:1 /etc " + base + "/ro ro - ext4 src rw\n", goodVFS, shimPID, nil},
		"no bind in shim":              {hostMI, goodVFS, shimPID, nil},
		"stacked writable bind":        {goodShim + shimBind(sub+"/rw", base+"/ro", "rw"), goodVFS, shimPID, nil},
		"missing shim mountinfo":       {"", goodVFS, shimPID, nil},
		"root backing":                 {goodShim, goodVFS, shimPID, []string{base + "/ro=/:ro"}},
		"empty backing":                {goodShim, goodVFS, shimPID, []string{base + "/ro=:ro"}},
		"relative backing":             {goodShim, goodVFS, shimPID, []string{base + "/ro=../x:ro"}},
		"duplicate dir":                {goodShim, goodVFS, shimPID, []string{export, export}},
		"backing outside host mounts":  {goodShim, goodVFS, shimPID, []string{base + "/ro=/run:ro"}},
		"sibling task overlay":         {goodShim, vfsRoot(sub+"/rw", "ro") + proc + "32 30 0:61 / " + point + " rw - overlay overlay rw,lowerdir=" + snaps + "/2/fs:" + snaps + "/1/fs,upperdir=" + snaps + "/9/fs,workdir=" + snaps + "/9/work\n", shimPID, nil},
	} {
		if err := verify(c.shim, c.vfs, c.nsPID, c.expected...); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
