// SPDX-License-Identifier: Apache-2.0

// Package cdi loads CNCF Container Device Interface (CDI) specs and injects
// matching container edits into OCI runtime specifications.
package cdi

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/opencontainers/runtime-spec/specs-go"
	"go.yaml.in/yaml/v3"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// DefaultDirs lists the standard CNCF CDI specification directories in load order.
var DefaultDirs = []string{"/etc/cdi", "/var/run/cdi"}

// DeviceStatFunc resolves device node type ("c" or "b"), major, and minor numbers from hostPath.
type DeviceStatFunc func(hostPath string) (devType string, major, minor int64, err error)

// Spec models a CNCF CDI specification document.
type Spec struct {
	CDIVersion     string            `json:"cdiVersion" yaml:"cdiVersion"`
	Kind           string            `json:"kind" yaml:"kind"`
	Annotations    map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	Devices        []Device          `json:"devices" yaml:"devices"`
	ContainerEdits ContainerEdits    `json:"containerEdits,omitempty" yaml:"containerEdits,omitempty"`
}

// Device models a single device entry inside a CDI Spec.
type Device struct {
	Name           string            `json:"name" yaml:"name"`
	Annotations    map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	ContainerEdits ContainerEdits    `json:"containerEdits,omitempty" yaml:"containerEdits,omitempty"`
}

// ContainerEdits describes OCI spec mutations defined by a CDI Spec or Device.
type ContainerEdits struct {
	Env            []string     `json:"env,omitempty" yaml:"env,omitempty"`
	DeviceNodes    []DeviceNode `json:"deviceNodes,omitempty" yaml:"deviceNodes,omitempty"`
	Mounts         []Mount      `json:"mounts,omitempty" yaml:"mounts,omitempty"`
	Hooks          []Hook       `json:"hooks,omitempty" yaml:"hooks,omitempty"`
	AdditionalGids []uint32     `json:"additionalGids,omitempty" yaml:"additionalGids,omitempty"`
}

// DeviceNode describes a device node edit in a CDI spec.
type DeviceNode struct {
	Path        string  `json:"path" yaml:"path"`
	HostPath    string  `json:"hostPath,omitempty" yaml:"hostPath,omitempty"`
	Type        string  `json:"type,omitempty" yaml:"type,omitempty"`
	Major       *int64  `json:"major,omitempty" yaml:"major,omitempty"`
	Minor       *int64  `json:"minor,omitempty" yaml:"minor,omitempty"`
	FileMode    *uint32 `json:"fileMode,omitempty" yaml:"fileMode,omitempty"`
	Permissions string  `json:"permissions,omitempty" yaml:"permissions,omitempty"`
	UID         *uint32 `json:"uid,omitempty" yaml:"uid,omitempty"`
	GID         *uint32 `json:"gid,omitempty" yaml:"gid,omitempty"`
}

// Mount describes a mount edit in a CDI spec.
type Mount struct {
	HostPath      string   `json:"hostPath" yaml:"hostPath"`
	ContainerPath string   `json:"containerPath" yaml:"containerPath"`
	Type          string   `json:"type,omitempty" yaml:"type,omitempty"`
	Options       []string `json:"options,omitempty" yaml:"options,omitempty"`
}

// Hook describes an OCI lifecycle hook edit in a CDI spec.
type Hook struct {
	HookName string   `json:"hookName" yaml:"hookName"`
	Path     string   `json:"path" yaml:"path"`
	Args     []string `json:"args,omitempty" yaml:"args,omitempty"`
	Env      []string `json:"env,omitempty" yaml:"env,omitempty"`
	Timeout  *int     `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// DiscoveredDevice summarizes a CDI device found in spec directories.
type DiscoveredDevice struct {
	QualifiedName string
	Vendor        string
	Class         string
	Kind          string
	Name          string
}

// LoadDirs loads all valid JSON/YAML CDI specs from dirs in order.
// Later specs with the same kind override earlier ones.
func LoadDirs(dirs []string) ([]Spec, error) {
	seenDirs := make(map[string]bool, len(dirs))
	byKind := make(map[string]Spec)
	var kinds []string

	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		canonical := canonicalDir(dir)
		if seenDirs[canonical] {
			continue
		}
		seenDirs[canonical] = true

		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("read cdi dir %s: %w", dir, err)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext != ".json" && ext != ".yaml" && ext != ".yml" {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			spec, err := loadSpecFile(path, ext)
			if err != nil {
				return nil, err
			}
			if spec.Kind == "" {
				continue
			}
			if _, exists := byKind[spec.Kind]; !exists {
				kinds = append(kinds, spec.Kind)
			}
			byKind[spec.Kind] = spec
		}
	}

	sort.Strings(kinds)
	out := make([]Spec, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, byKind[k])
	}
	return out, nil
}

func canonicalDir(dir string) string {
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(dir)
}

func loadSpecFile(path, ext string) (Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Spec{}, fmt.Errorf("read cdi spec %s: %w", path, err)
	}
	var spec Spec
	if ext == ".json" {
		if err := json.Unmarshal(raw, &spec); err != nil {
			return Spec{}, fmt.Errorf("parse json cdi spec %s: %w", path, err)
		}
	} else {
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			return Spec{}, fmt.Errorf("parse yaml cdi spec %s: %w", path, err)
		}
	}
	return spec, nil
}

// Discover returns deterministically sorted qualified CDI devices from dirs.
func Discover(dirs []string) ([]DiscoveredDevice, error) {
	specs, err := LoadDirs(dirs)
	if err != nil {
		return nil, err
	}
	var out []DiscoveredDevice
	for _, sp := range specs {
		for _, d := range sp.Devices {
			qname := sp.Kind + "=" + d.Name
			vendor, class, name, ok := domain.ParseCDIDevice(qname)
			if !ok {
				continue
			}
			out = append(out, DiscoveredDevice{
				QualifiedName: qname,
				Vendor:        vendor,
				Class:         class,
				Kind:          sp.Kind,
				Name:          name,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].QualifiedName < out[j].QualifiedName
	})
	return out, nil
}

// Resolve locates the CDI Spec and Device matching qualifiedName inside dirs.
func Resolve(dirs []string, qualifiedName string) (*Spec, *Device, error) {
	vendor, class, devName, ok := domain.ParseCDIDevice(qualifiedName)
	if !ok {
		return nil, nil, fmt.Errorf("invalid CDI device %q: %w", qualifiedName, domain.ErrValidation)
	}
	wantKind := vendor + "/" + class
	loaded, err := LoadDirs(dirs)
	if err != nil {
		return nil, nil, err
	}
	for _, sp := range loaded {
		if sp.Kind != wantKind {
			continue
		}
		for _, d := range sp.Devices {
			if d.Name == devName {
				spCopy := sp
				dCopy := d
				return &spCopy, &dCopy, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("CDI device %q not found: %w", qualifiedName, domain.ErrValidation)
}

// InjectOCI applies spec-level and device-level CDI edits into OCI spec s.
func InjectOCI(s *specs.Spec, spec *Spec, dev *Device, statFn DeviceStatFunc) error {
	if s == nil {
		return fmt.Errorf("oci spec is nil: %w", domain.ErrValidation)
	}
	if spec != nil {
		mergeAnnotations(s, spec.Annotations)
		if err := applyEdits(s, spec.ContainerEdits, statFn); err != nil {
			return err
		}
	}
	if dev != nil {
		mergeAnnotations(s, dev.Annotations)
		if err := applyEdits(s, dev.ContainerEdits, statFn); err != nil {
			return err
		}
	}
	return nil
}

func mergeAnnotations(s *specs.Spec, ann map[string]string) {
	if len(ann) == 0 {
		return
	}
	if s.Annotations == nil {
		s.Annotations = make(map[string]string, len(ann))
	}
	for k, v := range ann {
		s.Annotations[k] = v
	}
}

func applyEdits(s *specs.Spec, edits ContainerEdits, statFn DeviceStatFunc) error {
	for _, e := range edits.Env {
		if s.Process == nil {
			s.Process = &specs.Process{}
		}
		s.Process.Env = upsertEnv(s.Process.Env, e)
	}
	for _, dn := range edits.DeviceNodes {
		if err := applyDeviceNode(s, dn, statFn); err != nil {
			return err
		}
	}
	for _, m := range edits.Mounts {
		if m.ContainerPath == "" {
			continue
		}
		mType := m.Type
		if mType == "" {
			mType = "bind"
		}
		s.Mounts = upsertMount(s.Mounts, specs.Mount{
			Destination: m.ContainerPath,
			Type:        mType,
			Source:      m.HostPath,
			Options:     append([]string(nil), m.Options...),
		})
	}
	for _, h := range edits.Hooks {
		if err := appendHook(s, h); err != nil {
			return err
		}
	}
	if len(edits.AdditionalGids) > 0 {
		if s.Process == nil {
			s.Process = &specs.Process{}
		}
		for _, gid := range edits.AdditionalGids {
			if !slices.Contains(s.Process.User.AdditionalGids, gid) {
				s.Process.User.AdditionalGids = append(s.Process.User.AdditionalGids, gid)
			}
		}
	}
	return nil
}

func upsertEnv(env []string, entry string) []string {
	key, _, hasEq := strings.Cut(entry, "=")
	if !hasEq {
		return append(env, entry)
	}
	prefix := key + "="
	for i, existing := range env {
		if strings.HasPrefix(existing, prefix) {
			env[i] = entry
			return env
		}
	}
	return append(env, entry)
}

func applyDeviceNode(s *specs.Spec, dn DeviceNode, statFn DeviceStatFunc) error {
	hostPath := dn.HostPath
	if hostPath == "" {
		hostPath = dn.Path
	}
	perms := dn.Permissions
	if perms == "" {
		perms = "rwm"
	}

	devType := dn.Type
	var major, minor int64
	hasMajorMinor := dn.Major != nil && dn.Minor != nil
	if hasMajorMinor {
		major = *dn.Major
		minor = *dn.Minor
	}
	if devType == "" || !hasMajorMinor {
		if statFn == nil {
			return fmt.Errorf("stat function required for CDI device node %s", hostPath)
		}
		stType, stMaj, stMin, err := statFn(hostPath)
		if err != nil {
			return err
		}
		if devType == "" {
			devType = stType
		}
		if !hasMajorMinor {
			major = stMaj
			minor = stMin
		}
	}

	if s.Linux == nil {
		s.Linux = &specs.Linux{}
	}
	if s.Linux.Resources == nil {
		s.Linux.Resources = &specs.LinuxResources{}
	}

	linuxDev := specs.LinuxDevice{
		Path:  dn.Path,
		Type:  devType,
		Major: major,
		Minor: minor,
		UID:   dn.UID,
		GID:   dn.GID,
	}
	if dn.FileMode != nil {
		fm := os.FileMode(*dn.FileMode)
		linuxDev.FileMode = &fm
	}
	s.Linux.Devices = upsertLinuxDevice(s.Linux.Devices, linuxDev)

	majCopy := major
	minCopy := minor
	s.Linux.Resources.Devices = append(s.Linux.Resources.Devices, specs.LinuxDeviceCgroup{
		Allow:  true,
		Type:   devType,
		Major:  &majCopy,
		Minor:  &minCopy,
		Access: perms,
	})
	return nil
}

func upsertLinuxDevice(devs []specs.LinuxDevice, d specs.LinuxDevice) []specs.LinuxDevice {
	for i := range devs {
		if devs[i].Path == d.Path {
			devs[i] = d
			return devs
		}
	}
	return append(devs, d)
}

func upsertMount(mounts []specs.Mount, m specs.Mount) []specs.Mount {
	for i := range mounts {
		if mounts[i].Destination == m.Destination {
			mounts[i] = m
			return mounts
		}
	}
	return append(mounts, m)
}

func appendHook(s *specs.Spec, h Hook) error {
	if s.Hooks == nil {
		s.Hooks = &specs.Hooks{}
	}
	ociHook := specs.Hook{
		Path:    h.Path,
		Args:    append([]string(nil), h.Args...),
		Env:     append([]string(nil), h.Env...),
		Timeout: h.Timeout,
	}
	switch h.HookName {
	case "prestart":
		s.Hooks.Prestart = append(s.Hooks.Prestart, ociHook)
	case "createRuntime":
		s.Hooks.CreateRuntime = append(s.Hooks.CreateRuntime, ociHook)
	case "createContainer":
		s.Hooks.CreateContainer = append(s.Hooks.CreateContainer, ociHook)
	case "startContainer":
		s.Hooks.StartContainer = append(s.Hooks.StartContainer, ociHook)
	case "poststart":
		s.Hooks.Poststart = append(s.Hooks.Poststart, ociHook)
	case "poststop":
		s.Hooks.Poststop = append(s.Hooks.Poststop, ociHook)
	default:
		return fmt.Errorf("unsupported CDI hookName %q: %w", h.HookName, domain.ErrValidation)
	}
	return nil
}
