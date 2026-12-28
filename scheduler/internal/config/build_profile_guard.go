// SPDX-License-Identifier: Apache-2.0
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// AllowedVolumeConfig is one entry of builds.allowed_volumes: a host folder that holders of
// build:profile (without node:admin) may mount into the profiles it names. It is read from the
// bootstrap configuration file only, never from /v1/config.
type AllowedVolumeConfig struct {
	HostPath string `koanf:"host_path"`
	// ReadOnly: the mount must be ":ro" (default true).
	ReadOnly *bool `koanf:"read_only"`
	// AllowSubpaths: a folder below host_path may be mounted too.
	AllowSubpaths bool `koanf:"allow_subpaths"`
	// Profiles: the build profile names allowed to use this entry (required).
	Profiles []string `koanf:"profiles"`
}

func (a AllowedVolumeConfig) readOnly() bool { return a.ReadOnly == nil || *a.ReadOnly }

// coversLexically reports whether host (cleaned, unresolved) is the entry's folder or, with
// allow_subpaths, below it.
func (a AllowedVolumeConfig) coversLexically(host string) bool {
	entry := filepath.Clean(Expand(a.HostPath))
	return host == entry || (a.AllowSubpaths && under(host, entry))
}

// containsResolved reports whether resolved (a symlink-resolved host folder) is the entry's
// symlink-resolved folder or, with allow_subpaths, below it.
func (a AllowedVolumeConfig) containsResolved(resolved string) bool {
	entry, err := filepath.EvalSymlinks(filepath.Clean(Expand(a.HostPath)))
	if err != nil {
		return false
	}
	entry = filepath.Clean(entry)
	return resolved == entry || (a.AllowSubpaths && under(resolved, entry))
}

// ErrNeedsNodeAdmin marks a build profile change that only node:admin may make.
var ErrNeedsNodeAdmin = errors.New("needs node:admin")

// Isolation and runtime strength: a build:profile write may not set a profile below the node's
// default (builds.default_isolation, builds.default_runtime).
func isolationRank(iso string) int {
	if strings.EqualFold(strings.TrimSpace(iso), "sandbox") {
		return 1
	}
	return 0
}

func runtimeRank(rt string) int {
	rt = strings.ToLower(strings.TrimSpace(rt))
	if rt == "kata" || strings.HasPrefix(rt, "cloud:") {
		return 1
	}
	return 0
}

// refusedHostPaths are folders (and everything below them) never mountable through the
// allowlist; stateDirs also refuse their ancestors, since mounting a parent exposes them.
func refusedHostPaths() (refused, stateDirs []string) {
	refused = []string{"/etc", "/usr", "/boot", "/root", "/run", "/home", "/proc", "/sys", "/dev"}
	stateDirs = []string{"/var/lib/containerd", "/var/lib/nexus", "/run/containerd", DataDir(), Dir()}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		refused = append(refused, home)
	}
	return refused, stateDirs
}

func under(p, dir string) bool {
	dir = filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// CheckMountableHostPath resolves symlinks in p and refuses it when the resolved folder is /,
// a system or home folder, or a containerd or Nexus state folder (or one of their parents).
// It returns the resolved path.
func CheckMountableHostPath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q: must be an absolute path", p)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err != nil {
		return "", fmt.Errorf("%q: %w", p, err)
	}
	resolved = filepath.Clean(resolved)
	if resolved == "/" {
		return "", fmt.Errorf("%q resolves to /, which is never mountable", p)
	}
	refused, stateDirs := refusedHostPaths()
	for _, r := range refused {
		if under(resolved, r) {
			return "", fmt.Errorf("%q resolves to %s, under %s, which is never mountable", p, resolved, r)
		}
	}
	for _, s := range stateDirs {
		s = filepath.Clean(s)
		if under(resolved, s) || under(s, resolved) {
			return "", fmt.Errorf("%q resolves to %s, which holds containerd or Nexus state", p, resolved)
		}
	}
	return resolved, nil
}

// bootstrapDenied is the file's denied_host_paths as last read by Load. It lives outside
// BuildsConfig so that the builds section read back from the database, which never carries
// it, is still checked against it.
var bootstrapDenied atomic.Pointer[[]string]

func setDeniedHostPaths(d []string) {
	cp := append([]string(nil), d...)
	bootstrapDenied.Store(&cp)
}

func deniedHostPaths() []string {
	if p := bootstrapDenied.Load(); p != nil {
		return *p
	}
	return nil
}

func (c *Config) validateAllowedVolumes() error {
	if err := rootdomain.ValidateDeniedHostPaths(c.DeniedHostPaths); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.Builds == nil {
		return nil
	}
	setDeniedHostPaths(c.DeniedHostPaths)
	for i, a := range c.Builds.AllowedVolumes {
		at := fmt.Sprintf("config: builds.allowed_volumes[%d]", i)
		if len(a.Profiles) == 0 {
			return errors.New(at + ".profiles: the profile names allowed to use this mount (at least one)")
		}
		if _, err := CheckMountableHostPath(Expand(a.HostPath)); err != nil {
			return fmt.Errorf("%s.host_path: %w", at, err)
		}
		if err := rootdomain.CheckDeniedHostPath(Expand(a.HostPath), c.DeniedHostPaths); err != nil {
			return fmt.Errorf("%s.host_path: %w", at, err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Builds.DefaultIsolation)) {
	case "", "none", "sandbox":
	default:
		return errors.New("config: builds.default_isolation: none or sandbox")
	}
	return nil
}

// splitVolume splits HOST:CONTAINER[:ro|rw] into host and mode ("rw" when absent).
func splitVolume(v string) (host, mode string, ok bool) {
	parts := strings.Split(v, ":")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	mode = "rw"
	if len(parts) == 3 {
		mode = parts[2]
	}
	return parts[0], mode, true
}

// volumeAllowed reports whether the bootstrap allowlist lets profile name mount v. It resolves
// symlinks of both the volume's host folder and the entry, and checks the resolved folder.
func (b *BuildsConfig) volumeAllowed(name, v string) error {
	host, mode, ok := splitVolume(v)
	if !ok {
		return fmt.Errorf("volume %q: must be HOST:CONTAINER[:ro|rw]", v)
	}
	if strings.ContainsAny(host, "{}$") {
		return fmt.Errorf("volume %q: a placeholder in the host path needs node:admin", v)
	}
	resolved, err := CheckMountableHostPath(host)
	if err != nil {
		return fmt.Errorf("volume %q: %w", v, err)
	}
	if err := rootdomain.CheckDeniedHostPath(host, deniedHostPaths()); err != nil {
		return fmt.Errorf("volume %q: %w", v, err)
	}
	var reasons []string
	for _, a := range b.AllowedVolumes {
		listed := false
		for _, p := range a.Profiles {
			if p == name {
				listed = true
			}
		}
		if !a.containsResolved(resolved) {
			continue
		}
		if !listed {
			reasons = append(reasons, fmt.Sprintf("%s is not listed for profile %q", a.HostPath, name))
			continue
		}
		if a.readOnly() && mode != "ro" {
			reasons = append(reasons, fmt.Sprintf("%s may only be mounted :ro", a.HostPath))
			continue
		}
		return nil
	}
	if len(reasons) > 0 {
		return fmt.Errorf("volume %q: %s", v, strings.Join(reasons, "; "))
	}
	return fmt.Errorf("volume %q: not in builds.allowed_volumes", v)
}

// ProfileNeedsNodeAdmin lists what in profile pc (named name) only node:admin may set: a
// wrapper, no image, devices, gpus, secrets, a mount the bootstrap allowlist does not grant
// name, or isolation or runtime below the node's default. Empty: build:profile may set it.
func (b *BuildsConfig) ProfileNeedsNodeAdmin(name string, pc *BuildProfileConfig) []string {
	if pc == nil {
		return nil
	}
	if b == nil {
		b = &BuildsConfig{}
	}
	var out []string
	if len(pc.Wrapper) > 0 {
		out = append(out, "wrapper")
	}
	if strings.TrimSpace(pc.Image) == "" {
		out = append(out, "an empty image (host-executed profile)")
	}
	if len(pc.Devices) > 0 {
		out = append(out, "devices")
	}
	if pc.GPUs > 0 {
		out = append(out, "gpus")
	}
	if len(pc.Secrets) > 0 {
		out = append(out, "secrets")
	}
	if len(pc.Capabilities) > 0 {
		out = append(out, "capabilities")
	}
	switch strings.ToLower(strings.TrimSpace(pc.Network)) {
	case "", "none":
	default:
		out = append(out, "network "+pc.Network)
	}
	rt := strings.ToLower(strings.TrimSpace(pc.Runtime))
	switch {
	case rt == "", rt == "containerd", rt == "kata", strings.HasPrefix(rt, "cloud:") && len(rt) > len("cloud:"):
	default:
		out = append(out, "runtime "+pc.Runtime)
	}
	if isolationRank(pc.Isolation) < isolationRank(b.DefaultIsolation) {
		out = append(out, "isolation below the node default ("+b.DefaultIsolation+")")
	}
	if runtimeRank(pc.Runtime) < runtimeRank(b.DefaultRuntime) {
		out = append(out, "runtime below the node default ("+b.DefaultRuntime+")")
	}
	for _, v := range pc.Volumes {
		if err := b.volumeAllowed(name, v); err != nil {
			out = append(out, err.Error())
		}
	}
	sort.Strings(out)
	return out
}

// CheckLaunchVolumes re-checks, when a build of profile name starts, every expanded volume
// that the bootstrap allowlist covers: its host folder's symlinks are resolved again, and the
// resolved folder must be mountable and still inside an allowlist entry that covers the volume
// (the same containment check as at save time), so a link swapped after the profile was saved
// can reach neither a refused folder nor any folder outside the allowlist. Volumes the
// allowlist does not cover were set by node:admin and are left alone.
func (b *BuildsConfig) CheckLaunchVolumes(name string, vols []string) error {
	if b == nil || len(b.AllowedVolumes) == 0 {
		return nil
	}
	for _, v := range vols {
		host, _, ok := splitVolume(v)
		if !ok {
			continue
		}
		clean := filepath.Clean(host)
		var covering []AllowedVolumeConfig
		for _, a := range b.AllowedVolumes {
			if a.coversLexically(clean) {
				covering = append(covering, a)
			}
		}
		if len(covering) == 0 {
			continue
		}
		resolved, err := CheckMountableHostPath(host)
		if err != nil {
			return fmt.Errorf("build profile %s: volume %q: %w", name, v, err)
		}
		contained := false
		for _, a := range covering {
			if a.containsResolved(resolved) {
				contained = true
				break
			}
		}
		if !contained {
			return fmt.Errorf("build profile %s: volume %q: resolves to %s, outside builds.allowed_volumes", name, v, resolved)
		}
	}
	return nil
}
