// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/api/types/runtimeoptions/v1"
	"github.com/containerd/typeurl/v2"
	toml "github.com/pelletier/go-toml/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

const qemuConfig = `# the host's
[hypervisor.qemu]
kernel = "/vmlinux"
shared_fs = "virtio-fs"
virtio_fs_extra_args = ["-o", "announce_submounts"]
`

// kataHost is a host with a Kata shim and no configuration yet.
type kataHost struct {
	t     *testing.T
	root  string
	paths []string // where the shim looks
	state string
}

// newKataHost installs a shim of the given kind ("Rust" or "Golang").
func newKataHost(t *testing.T, shim string) *kataHost {
	t.Helper()
	h := &kataHost{t: t, root: t.TempDir(), state: filepath.Join(t.TempDir(), "state", "kata")}
	real := kataConfigPaths
	t.Cleanup(func() { kataConfigPaths = real })
	kataConfigPaths = map[string][]string{}
	for kind, paths := range real {
		for _, p := range paths {
			kataConfigPaths[kind] = append(kataConfigPaths[kind], filepath.Join(h.root, p))
		}
	}
	h.paths = kataConfigPaths[shim]
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	h.installShim("echo 'Kata Containers containerd shim (" + shim + "): id: io.containerd.kata.v2, version: 4.4.0, commit: x'")
	return h
}

func (h *kataHost) installShim(body string) {
	h.t.Helper()
	writeScript(h.t, filepath.Join(os.Getenv("PATH"), "containerd-shim-kata-v2"), body)
}

func (h *kataHost) write(path, content string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *kataHost) dropIn(main, name, content string) {
	h.t.Helper()
	h.write(filepath.Join(filepath.Dir(main), "config.d", name), content)
}

// extraArgs reads the copy at path as a shim does, and returns qemu's options.
func (h *kataHost) extraArgs(path string) []any {
	h.t.Helper()
	cfg, err := readKataConfig(path)
	if err != nil {
		h.t.Fatal(err)
	}
	args, _ := cfg.merged["hypervisor"].(map[string]any)["qemu"].(map[string]any)["virtio_fs_extra_args"].([]any)
	return args
}

// configPath returns the Kata configuration the container was created with.
func (e recreateEnv) configPath(t *testing.T) string {
	t.Helper()
	opts := e.containers.record.Runtime.Options
	if opts == nil {
		return ""
	}
	v, err := typeurl.UnmarshalAny(opts)
	if err != nil {
		t.Fatal(err)
	}
	o, ok := v.(*runtimeoptions.Options)
	if !ok || o.ConfigPath == "" {
		t.Fatalf("options = %#v", v)
	}
	return o.ConfigPath
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &out
}

// launches are the ways in which a container is made.
var launches = map[string]func(recreateEnv, string, ...domain.CreateOpt) error{
	"create": func(e recreateEnv, handler string, opts ...domain.CreateOpt) error {
		e.containers.record = nil
		e.runtime.snapshotter = "overlayfs" // no warning about btrfs
		return e.runtime.Create(context.Background(), "vm2", "img", handler, opts...)
	},
	"recreate": func(e recreateEnv, handler string, opts ...domain.CreateOpt) error {
		return e.runtime.Recreate(context.Background(), "vm1", "img", handler, opts...)
	},
	"start": func(e recreateEnv, handler string, opts ...domain.CreateOpt) error {
		e.containers.record.Runtime.Name = handler
		return e.runtime.Start(context.Background(), "vm1", opts...)
	},
}

func TestKataConfigPathOrder(t *testing.T) {
	want := map[string][]string{
		"Rust":   {"/etc/kata-containers/runtime-rs", "/usr/share/defaults/kata-containers/runtime-rs", "/opt/kata/share/defaults/kata-containers/runtime-rs"},
		"Golang": {"/etc/kata-containers", "/usr/share/defaults/kata-containers", "/opt/kata/share/defaults/kata-containers"},
	}
	for shim, dirs := range want {
		t.Run(shim, func(t *testing.T) {
			h := newKataHost(t, shim)
			// The other shim's files must not count.
			for _, paths := range kataConfigPaths {
				for _, p := range paths {
					h.write(p, qemuConfig)
				}
			}
			for _, dir := range dirs {
				p := filepath.Join(h.root, dir, "configuration.toml")
				got, _, err := KataConfig(context.Background(), kataRuntime)
				if err != nil || got != p {
					t.Fatalf("config = %q, %v; want %q", got, err, p)
				}
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
			if got, _, err := KataConfig(context.Background(), kataRuntime); err == nil {
				t.Errorf("config = %q, want an error", got)
			}
		})
	}
}

// config.d is next to the file that a symlink leads to, not next to the link.
func TestKataConfigFollowsSymlink(t *testing.T) {
	h := newKataHost(t, "Rust")
	real := filepath.Join(h.root, "real", "configuration-qemu.toml")
	h.write(real, qemuConfig)
	h.dropIn(real, "10.toml", "[hypervisor.qemu]\nkernel = '/right'")
	h.dropIn(h.paths[0], "10.toml", "[hypervisor.qemu]\nkernel = '/wrong'")
	if err := os.Symlink(real, h.paths[0]); err != nil {
		t.Fatal(err)
	}
	path, settings, err := KataConfig(context.Background(), kataRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if kernel := settings["hypervisor"].(map[string]any)["qemu"].(map[string]any)["kernel"]; path != real || kernel != "/right" {
		t.Errorf("path %q, kernel %q", path, kernel)
	}
}

func TestNestedContainersGetXattrs(t *testing.T) {
	for _, shim := range []string{"Rust", "Golang"} {
		for name, launch := range launches {
			t.Run(shim+" "+name, func(t *testing.T) {
				h := newKataHost(t, shim)
				out := captureLog(t)
				h.write(h.paths[2], qemuConfig)
				h.dropIn(h.paths[2], "50-args.toml", "[hypervisor.qemu]\nvirtio_fs_extra_args = ['--thread-pool-size=1']")
				h.dropIn(h.paths[2], "zzz", "[hypervisor.qemu]\ndefault_vcpus = 3")
				e := newRecreateEnvFor(t, name)
				// A relative directory must not reach the shim.
				t.Chdir(filepath.Dir(h.root))
				rel, err := filepath.Rel(filepath.Dir(h.root), h.state)
				if err != nil {
					t.Fatal(err)
				}
				e.runtime.SetKataConfigDir(rel)
				if err := launch(e, kataRuntime, domain.WithNestedContainers()); err != nil {
					t.Fatal(err)
				}
				path := e.configPath(t)
				if !filepath.IsAbs(path) || !strings.HasPrefix(path, h.state) {
					t.Fatalf("config path = %q", path)
				}
				if got, want := h.extraArgs(path), []any{"--thread-pool-size=1", virtiofsdXattrMap}; !reflect.DeepEqual(got, want) {
					t.Errorf("args = %q, want %q", got, want)
				}
				if out.Len() != 0 {
					t.Errorf("logged %s", out)
				}

				// The host's files are there unchanged, and only one more.
				copied, err := readKataConfig(path)
				if err != nil {
					t.Fatal(err)
				}
				host, err := readKataConfig(h.paths[2])
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(copied.main, host.main) || len(copied.dropIns) != 3 || !reflect.DeepEqual(copied.dropIns[:2], host.dropIns) {
					t.Errorf("copy = %+v, host %+v", copied, host)
				}
				err = filepath.WalkDir(h.state, func(p string, d os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					fi, err := d.Info()
					if err == nil && fi.Mode().Perm()&0o077 != 0 {
						t.Errorf("%s is %v", p, fi.Mode())
					}
					return err
				})
				if err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// newRecreateEnvFor is newRecreateEnv, with the snapshotter that "create" uses.
func newRecreateEnvFor(t *testing.T, launch string) recreateEnv {
	t.Helper()
	if launch == "create" {
		e := newMixedEnv(t)
		return e.recreateEnv
	}
	return newRecreateEnv(t)
}

func TestNestedConfigFollowsHost(t *testing.T) {
	h := newKataHost(t, "Rust")
	h.write(h.paths[0], qemuConfig)
	e := newRecreateEnv(t)
	e.runtime.SetKataConfigDir(h.state)
	start := func() string {
		t.Helper()
		if err := launches["start"](e, kataRuntime, domain.WithNestedContainers()); err != nil {
			t.Fatal(err)
		}
		return e.configPath(t)
	}
	first := start()
	if again := start(); again != first {
		t.Errorf("unchanged config: %q, then %q", first, again)
	}

	h.write(h.paths[0], strings.Replace(qemuConfig, "announce_submounts", "modcaps=+x", 1))
	second := start()
	if got := h.extraArgs(second); !reflect.DeepEqual(got, []any{"-o", "modcaps=+x", virtiofsdXattrMap}) {
		t.Errorf("after a change: %q", got)
	}
	// A VM that is still running may need its own again.
	if got := h.extraArgs(first); !reflect.DeepEqual(got, []any{"-o", "announce_submounts", virtiofsdXattrMap}) {
		t.Errorf("the earlier copy: %q", got)
	}

	// A change in config.d counts too.
	h.dropIn(h.paths[0], "1.toml", "[hypervisor.qemu]\nvirtio_fs_extra_args = []")
	if got := h.extraArgs(start()); !reflect.DeepEqual(got, []any{virtiofsdXattrMap}) {
		t.Errorf("after a change in config.d: %q", got)
	}

	// A damaged copy is replaced.
	if err := os.WriteFile(second, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(filepath.Dir(h.paths[0]), "config.d")); err != nil {
		t.Fatal(err)
	}
	if got := start(); got != second || len(h.extraArgs(got)) != 3 {
		t.Errorf("damaged copy: %q, %q", got, h.extraArgs(got))
	}
}

func TestNestedConfigParallel(t *testing.T) {
	h := newKataHost(t, "Rust")
	h.write(h.paths[0], qemuConfig)
	r := &Runtime{kataConfigDir: h.state}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			path, err := r.nestedKataConfig(context.Background(), kataRuntime)
			if err != nil {
				t.Error(err)
				return
			}
			if cfg, err := readKataConfig(path); err != nil || len(cfg.dropIns) != 1 {
				t.Errorf("copy = %+v, %v", cfg, err)
			}
		})
	}
	wg.Wait()
	if entries, err := os.ReadDir(h.state); err != nil || len(entries) != 1 {
		t.Errorf("left behind %v, %v", entries, err)
	}
}

// Whatever is wrong, the VM starts as it would without this, and the log says why.
func TestNestedContainersStartWithoutXattrs(t *testing.T) {
	config := func(s string) func(*kataHost) {
		return func(h *kataHost) { h.write(h.paths[0], s) }
	}
	for _, tc := range []struct {
		name   string
		setup  func(*kataHost)
		reason string
	}{
		{"no shim", func(h *kataHost) { config(qemuConfig)(h); h.t.Setenv("PATH", h.t.TempDir()) }, "executable file not found"},
		{"shim fails", func(h *kataHost) { config(qemuConfig)(h); h.installShim("exit 3") }, "exit status 3"},
		{"unknown shim", func(h *kataHost) {
			config(qemuConfig)(h)
			h.installShim("echo containerd shim: version: 1.0.0")
		}, "which Kata shim"},
		{"no config", func(*kataHost) {}, "no Kata configuration found"},
		{"invalid config", config("[hypervisor"), "parse"},
		{"invalid config.d", func(h *kataHost) { config(qemuConfig)(h); h.dropIn(h.paths[0], "x", "=") }, "parse"},
		{"no hypervisor", config(""), "shared_fs"},
		{"no virtio-fs", config("[hypervisor.qemu]\nshared_fs = 'none'"), "shared_fs"},
		{"args not strings", config("[hypervisor.qemu]\nshared_fs = 'virtio-fs'\nvirtio_fs_extra_args = [1]"), "not a string"},
		{"args not an array", config("[hypervisor.qemu]\nshared_fs = 'virtio-fs'\nvirtio_fs_extra_args = 'x'"), "not an array"},
		{"has xattr", config("[hypervisor.qemu]\nshared_fs = 'virtio-fs'\nvirtio_fs_extra_args = ['--xattr']"), "already has --xattr"},
		{"has xattrmap", func(h *kataHost) {
			config(qemuConfig)(h)
			h.dropIn(h.paths[0], "x", "[hypervisor.qemu]\nvirtio_fs_extra_args = ['--xattrmap=:map::user.x.:']")
		}, "already has --xattrmap"},
		{"has -o xattr", config("[hypervisor.qemu]\nshared_fs = 'virtio-fs'\nvirtio_fs_extra_args = ['-o', 'xattr']"), "already has -o xattr"},
		{"unwritable state", func(h *kataHost) { config(qemuConfig)(h); h.write(filepath.Dir(h.state), "a file") }, "not a directory"},
	} {
		for name, launch := range launches {
			t.Run(tc.name+" "+name, func(t *testing.T) {
				h := newKataHost(t, "Rust")
				tc.setup(h)
				out := captureLog(t)
				e := newRecreateEnvFor(t, name)
				e.runtime.SetKataConfigDir(h.state)
				if err := launch(e, kataRuntime, domain.WithNestedContainers()); err != nil {
					t.Fatalf("the VM did not start: %v", err)
				}
				if got := e.configPath(t); got != "" {
					t.Errorf("config path = %q", got)
				}
				if s := out.String(); !strings.Contains(s, "WARN") || !strings.Contains(s, tc.reason) {
					t.Errorf("log = %q, want a warning with %q", s, tc.reason)
				}
			})
		}
	}
}

func TestOtherVMsGetNoRuntimeOptions(t *testing.T) {
	for _, handler := range []string{kataRuntime, runcRuntime} {
		for name, launch := range launches {
			t.Run(handler+" "+name, func(t *testing.T) {
				h := newKataHost(t, "Rust")
				h.write(h.paths[0], qemuConfig)
				e := newRecreateEnvFor(t, name)
				e.runtime.SetKataConfigDir(h.state)
				if err := launch(e, handler); err != nil {
					t.Fatal(err)
				}
				if opts := e.containers.record.Runtime.Options; opts != nil {
					t.Errorf("options = %v, want none", opts)
				}
				if _, err := os.Stat(h.state); !os.IsNotExist(err) {
					t.Errorf("made a copy: %v", err)
				}
			})
		}
	}
}

// The health check looks at the kernel that the installed shim boots.
func TestKataKernelCheckForEachShim(t *testing.T) {
	for _, shim := range []string{"Rust", "Golang"} {
		t.Run(shim, func(t *testing.T) {
			h := newKataHost(t, shim)
			kernel := func(name, version string) string {
				p := filepath.Join(h.root, name)
				h.write(p, "\x00Linux version "+version+" (x)\x00")
				return fmt.Sprintf("[hypervisor.qemu]\nkernel = %q\n", p)
			}
			for kind, paths := range kataConfigPaths {
				if kind != shim {
					h.write(paths[0], kernel("other", "1.0.0"))
				}
			}
			h.write(h.paths[1], kernel("old", "1.0.0"))
			h.dropIn(h.paths[1], "kernel.toml", kernel("new", "6.19.6"))
			check := app.NewKataKernelCheck("6.19.6", time.Minute, func(ctx context.Context) (string, map[string]any, error) {
				return KataConfig(ctx, kataRuntime)
			})
			if r := check.Check(context.Background()); r.Status != app.StatusHealthy || !strings.Contains(r.Message, "new") {
				t.Errorf("check = %+v", r)
			}
			h.installShim("exit 1")
			if r := check.Check(context.Background()); r.Status != app.StatusDegraded || !strings.Contains(r.Message, "which Kata configuration") {
				t.Errorf("shim that can't be asked: %+v", r)
			}
		})
	}
}

func TestXattrOption(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"--thread-pool-size=1", "--announce-submounts"}, ""},
		{[]string{"--xattr"}, "--xattr"},
		{[]string{"--xattrmap", ":map::user.x.:"}, "--xattrmap"},
		{[]string{"-o", "xattr"}, "-o xattr"},
		{[]string{"-o", "xattrmap=:map::user.x.:"}, "-o xattrmap=:map::user.x.:"},
		{[]string{"-o", "cache=auto,xattr,writeback"}, "-o xattr"},
		{[]string{"-oxattr"}, "-o xattr"},
		{[]string{"-o=xattr"}, "-o xattr"},
		{[]string{"-ocache=auto,xattrmap=:map::user.x.:"}, "-o xattrmap=:map::user.x.:"},
		{[]string{"-o", "cache=auto", "-o", "xattr"}, "-o xattr"},
		{[]string{"-o", "cache=auto,no_xattr"}, ""},
		{[]string{"-o"}, ""},
	} {
		if got := xattrOption(tc.args); got != tc.want {
			t.Errorf("xattrOption(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// The copy is valid TOML for names that need quoting as well.
func TestXattrDropInKeepsHypervisorsApart(t *testing.T) {
	cfg := &kataConfig{merged: map[string]any{}}
	if err := toml.Unmarshal([]byte("[hypervisor.'a b']\nshared_fs = 'virtio-fs'\n[hypervisor.other]\nshared_fs = 'none'"), &cfg.merged); err != nil {
		t.Fatal(err)
	}
	f, err := cfg.xattrDropIn()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := toml.Unmarshal(f.Data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"hypervisor": map[string]any{"a b": map[string]any{"virtio_fs_extra_args": []any{virtiofsdXattrMap}}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

// The isolated runtime's configuration is the one file it names: the host's default files, which
// are valid here, never stand in for it.
func TestIsolatedKataConfig(t *testing.T) {
	const runtimeName = "io.containerd.kata-isolated.v2"
	h := newKataHost(t, "Rust")
	h.write(h.paths[0], qemuConfig)
	path := filepath.Join(h.root, "isolated", "configuration.toml")
	check := func() error { return IsolatedKataConfig(context.Background(), runtimeName, path) }
	h.write(path, qemuConfig)
	if err := check(); err == nil {
		t.Fatal("accepted without the isolated shim")
	}
	writeScript(t, filepath.Join(os.Getenv("PATH"), "containerd-shim-kata-isolated-v2"), "echo 'Kata Containers containerd shim (Rust)'")
	if err := check(); err != nil {
		t.Fatal(err)
	}
	h.write(path, "[hypervisor.firecracker]\n")
	if err := check(); err == nil {
		t.Fatal("accepted Firecracker")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("fell back to a default file")
	}
}
