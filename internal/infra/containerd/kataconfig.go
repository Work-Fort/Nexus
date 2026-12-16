// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/api/types/runtimeoptions/v1"
	toml "github.com/pelletier/go-toml/v2"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// virtiofsdXattrMap turns on extended attributes in a VM, and stores all of
// them on the host under user.virtiofs. Without the mapping, which plain
// --xattr lacks, root in a VM could set security.capability on a host file.
const virtiofsdXattrMap = "--xattrmap=:prefix:all::user.virtiofs.::bad:all:::"

// kataConfigPaths are the files in which each of Kata's shims looks for its
// configuration; the first that exists wins. The Rust shim has exactly this
// list. The Go shim has /etc and, depending on how it was built, one of the
// other two. Replaced by tests.
var kataConfigPaths = map[string][]string{
	"Rust": {
		"/etc/kata-containers/runtime-rs/configuration.toml",
		"/usr/share/defaults/kata-containers/runtime-rs/configuration.toml",
		"/opt/kata/share/defaults/kata-containers/runtime-rs/configuration.toml",
	},
	"Golang": {
		"/etc/kata-containers/configuration.toml",
		"/usr/share/defaults/kata-containers/configuration.toml",
		"/opt/kata/share/defaults/kata-containers/configuration.toml",
	},
}

// kataFile is a file of a Kata configuration.
type kataFile struct {
	Name string
	Data []byte
}

// kataConfig is a Kata configuration as a shim reads it.
type kataConfig struct {
	path    string // of the main file, without symlinks
	main    []byte
	dropIns []kataFile     // the files of config.d, in the order they apply
	merged  map[string]any // the result
}

// KataConfig finds the configuration that the Kata shim of runtimeName uses. It
// returns the path of the main file, and the settings after config.d is applied.
func KataConfig(ctx context.Context, runtimeName string) (path string, settings map[string]any, err error) {
	cfg, err := findKataConfig(ctx, runtimeName)
	if err != nil {
		return "", nil, err
	}
	return cfg.path, cfg.merged, nil
}

func findKataConfig(ctx context.Context, runtimeName string) (*kataConfig, error) {
	version, err := shimVersion(ctx, runtimeName)
	if err != nil {
		return nil, fmt.Errorf("ask the Kata shim for its version: %w", err)
	}
	var paths []string
	for shim, p := range kataConfigPaths {
		if strings.Contains(version, "("+shim+")") {
			paths = p
		}
	}
	if paths == nil {
		return nil, fmt.Errorf("cannot tell which Kata shim this is: %q", version)
	}
	for _, p := range paths {
		// Like the shims, which look for config.d next to the real file.
		file, err := filepath.EvalSymlinks(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			// The shim runs as root and may be able to read it, so the next
			// file would be the wrong one.
			return nil, err
		}
		return readKataConfig(file)
	}
	return nil, fmt.Errorf("no Kata configuration found in %s", strings.Join(paths, ", "))
}

// readKataConfig reads the configuration at path and the files in config.d next
// to it.
func readKataConfig(path string) (*kataConfig, error) {
	cfg := &kataConfig{path: path, merged: map[string]any{}}
	apply := func(p string) ([]byte, error) {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		settings := map[string]any{}
		if err := toml.Unmarshal(data, &settings); err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		mergeTables(cfg.merged, settings)
		return data, nil
	}
	var err error
	if cfg.main, err = apply(path); err != nil {
		return nil, err
	}
	dir := filepath.Join(filepath.Dir(path), "config.d")
	entries, err := os.ReadDir(dir) // sorted by name
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		// The shims read every file, whatever its extension.
		data, err := apply(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		cfg.dropIns = append(cfg.dropIns, kataFile{e.Name(), data})
	}
	return cfg, nil
}

// mergeTables puts src over dst as the shims do: tables are merged, everything
// else is replaced.
func mergeTables(dst, src map[string]any) {
	for k, v := range src {
		from, ok := v.(map[string]any)
		to, ok2 := dst[k].(map[string]any)
		if ok && ok2 {
			mergeTables(to, from)
		} else {
			dst[k] = v
		}
	}
}

// xattrOption returns the first of virtiofsd's options args that is about
// extended attributes, or "". These are --xattr and --xattrmap, and in the old
// style xattr and xattrmap in the comma-separated list of an -o.
func xattrOption(args []string) string {
	for i, arg := range args {
		if strings.HasPrefix(arg, "--xattr") {
			return arg
		}
		list, ok := strings.CutPrefix(arg, "-o")
		if !ok {
			continue
		}
		if list == "" && i+1 < len(args) {
			list = args[i+1]
		}
		for _, opt := range strings.Split(strings.TrimPrefix(list, "="), ",") {
			if strings.HasPrefix(opt, "xattr") {
				return "-o " + opt
			}
		}
	}
	return ""
}

// xattrDropIn returns the file that, put into config.d, adds virtiofsdXattrMap
// to the virtiofsd options of every hypervisor that uses virtiofsd.
func (c *kataConfig) xattrDropIn() (kataFile, error) {
	hypervisors, _ := c.merged["hypervisor"].(map[string]any)
	changed := map[string]any{}
	for name, v := range hypervisors {
		h, _ := v.(map[string]any)
		if h["shared_fs"] != "virtio-fs" {
			continue
		}
		args, ok := []any{}, true
		if old, has := h["virtio_fs_extra_args"]; has {
			if args, ok = old.([]any); !ok {
				return kataFile{}, fmt.Errorf("virtio_fs_extra_args of hypervisor %s in %s is not an array", name, c.path)
			}
		}
		options := make([]string, len(args))
		for i, a := range args {
			if options[i], ok = a.(string); !ok {
				return kataFile{}, fmt.Errorf("virtio_fs_extra_args of hypervisor %s in %s has an element that is not a string", name, c.path)
			}
		}
		if opt := xattrOption(options); opt != "" {
			return kataFile{}, fmt.Errorf("virtio_fs_extra_args of hypervisor %s in %s already has %s", name, c.path, opt)
		}
		changed[name] = map[string]any{"virtio_fs_extra_args": append(args[:len(args):len(args)], virtiofsdXattrMap)}
	}
	if len(changed) == 0 {
		return kataFile{}, fmt.Errorf(`no hypervisor in %s has shared_fs = "virtio-fs"`, c.path)
	}
	data, err := toml.Marshal(map[string]any{"hypervisor": changed})
	if err != nil {
		return kataFile{}, err
	}
	// It has to sort after all others.
	name := "zz-nexus.toml"
	if n := len(c.dropIns); n > 0 && c.dropIns[n-1].Name >= name {
		name = c.dropIns[n-1].Name + "-nexus.toml"
	}
	return kataFile{name, data}, nil
}

// SetKataConfigDir sets the directory for the Kata configurations of VMs with
// nested containers. Without one, these VMs use the host's as it is.
func (r *Runtime) SetKataConfigDir(dir string) { r.kataConfigDir = dir }

// runtimeOptions returns the runtime options of container id. They are nil,
// except for a VM with nested containers: rootless Podman can only store files
// on virtiofs if that has extended attributes. Such a VM also starts if it
// cannot have them, because the rest works.
func (r *Runtime) runtimeOptions(ctx context.Context, id, runtimeName string, nestedContainers bool) any {
	if !nestedContainers || !domain.IsKataRuntime(runtimeName) {
		return nil
	}
	path, err := r.nestedKataConfig(ctx, runtimeName)
	if err != nil {
		log.Warn("nested containers: no extended attributes on the VM's file systems, so rootless Podman can't keep its storage on a drive",
			"id", id, "reason", err)
		return nil
	}
	return &runtimeoptions.Options{ConfigPath: path}
}

// nestedKataConfig makes a copy of the host's current Kata configuration with
// extended attributes turned on, and returns the path of its main file.
//
// Each distinct configuration has a directory of its own, named after its
// content, which is never changed. So a shim never reads a mix of two, and
// running VMs keep theirs: the Rust shim reads it again to clean up after a
// crash. Old ones are small, and stay.
func (r *Runtime) nestedKataConfig(ctx context.Context, runtimeName string) (string, error) {
	if r.kataConfigDir == "" {
		return "", errors.New("no directory for the Kata configuration is set")
	}
	base, err := filepath.Abs(r.kataConfigDir) // the shim has another working directory
	if err != nil {
		return "", err
	}
	cfg, err := findKataConfig(ctx, runtimeName)
	if err != nil {
		return "", err
	}
	dropIn, err := cfg.xattrDropIn()
	if err != nil {
		return "", err
	}
	dropIns := append(cfg.dropIns, dropIn)

	hash := sha256.New()
	fmt.Fprintf(hash, "%q", cfg.main)
	for _, f := range dropIns {
		fmt.Fprintf(hash, "%q%q", f.Name, f.Data)
	}
	dir := filepath.Join(base, hex.EncodeToString(hash.Sum(nil)))
	path := filepath.Join(dir, "configuration.toml")

	r.kataConfigMu.Lock()
	defer r.kataConfigMu.Unlock()
	// A copy may be there but damaged, e.g. after a power failure.
	if have, err := readKataConfig(path); err == nil &&
		string(have.main) == string(cfg.main) && reflect.DeepEqual(have.dropIns, dropIns) {
		return path, nil
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(base, ".new-") // only for this user, and root
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp) //nolint:errcheck // gone if all went well
	if err := os.WriteFile(filepath.Join(tmp, "configuration.toml"), cfg.main, 0o600); err != nil {
		return "", err
	}
	if err := os.Mkdir(filepath.Join(tmp, "config.d"), 0o700); err != nil {
		return "", err
	}
	for _, f := range dropIns {
		if err := os.WriteFile(filepath.Join(tmp, "config.d", f.Name), f.Data, 0o600); err != nil {
			return "", err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	return path, nil
}
