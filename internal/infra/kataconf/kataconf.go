// SPDX-License-Identifier: Apache-2.0

// Package kataconf reads Kata configurations as Kata's shims do, and holds the explicit
// configuration of the isolated runtime, which the daemon and the isolated shim share.
package kataconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	// IsolatedPath is the dedicated QEMU-only configuration of io.containerd.kata-isolated.v2.
	// Nothing falls back to Kata's own default files when it is missing.
	IsolatedPath = "/etc/nexus/kata-isolated/configuration.toml"
	// PathAnnotation is Kata's OCI annotation for a sandbox's configuration path.
	PathAnnotation = "io.katacontainers.config_path"
	// PathEnv is an environment variable from which Kata's shims take the path when the runtime
	// options have none. Since 4.5.0 they refuse any file there that Kata does not ship, so the
	// isolated shim unsets it.
	PathEnv = "KATA_CONF_FILE"
)

// ErrRefused: the configuration cannot be used for isolated sandboxes.
var ErrRefused = errors.New("isolated kata configuration refused")

// File is a file of a Kata configuration.
type File struct {
	Name string
	Data []byte
}

// Config is a Kata configuration as a shim reads it.
type Config struct {
	Path    string // of the main file
	Main    []byte
	DropIns []File         // the files of config.d, in the order they apply
	Merged  map[string]any // the result
}

// Read reads the configuration at path and the files in config.d next to it.
func Read(path string) (*Config, error) {
	cfg := &Config{Path: path, Merged: map[string]any{}}
	apply := func(p string) ([]byte, error) {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		settings := map[string]any{}
		if err := toml.Unmarshal(data, &settings); err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		mergeTables(cfg.Merged, settings)
		return data, nil
	}
	var err error
	if cfg.Main, err = apply(path); err != nil {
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
		cfg.DropIns = append(cfg.DropIns, File{e.Name(), data})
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

// CheckPath refuses a path that is empty (Kata would silently pick a default file) or not
// clean and absolute.
func CheckPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: no configuration path is set", ErrRefused)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%w: path %q is not clean and absolute", ErrRefused, path)
	}
	return nil
}

// RequireQEMU reads the configuration at exactly path, with its config.d, and refuses it unless
// QEMU is the only hypervisor it configures and the one it selects. It never looks elsewhere.
func RequireQEMU(path string) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	// Like the shims, which look for config.d next to the real file.
	file, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	cfg, err := Read(file)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	hv, _ := cfg.Merged["hypervisor"].(map[string]any)
	if _, qemu := hv["qemu"].(map[string]any); !qemu || len(hv) != 1 {
		return fmt.Errorf("%w: %s must configure the qemu hypervisor only", ErrRefused, path)
	}
	rt, _ := cfg.Merged["runtime"].(map[string]any)
	if name, set := rt["hypervisor_name"]; set && name != "qemu" {
		return fmt.Errorf("%w: %s selects hypervisor %v, not qemu", ErrRefused, path, name)
	}
	return nil
}
