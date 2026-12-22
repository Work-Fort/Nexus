// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// SecretsMountPath is where a VM's secret files appear, each as
// SecretsMountPath/<name>, in a read-only tmpfs owned by root.
const SecretsMountPath = "/run/nexus/secrets"

// CheckNotSecretsPath refuses a mount path inside a VM that is
// SecretsMountPath or under it: a start mounts the secret files there (or
// drops what is mounted there), so such a mount would be dropped or replaced.
// /var/run/nexus/secrets is refused too.
func CheckNotSecretsPath(field, path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil
	}
	cleaned := filepath.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = filepath.Clean("/" + cleaned)
	}
	// /var/run is a symlink to /run in most images.
	if rest, ok := strings.CutPrefix(cleaned, "/var/run/"); ok {
		cleaned = "/run/" + rest
	}
	if cleaned == SecretsMountPath || strings.HasPrefix(cleaned, SecretsMountPath+"/") {
		return fmt.Errorf("%s %q is reserved for secret files (%s): %w", field, path, SecretsMountPath, ErrValidation)
	}
	return nil
}

// SecretsTmpfsBytes is the size of the tmpfs that holds a VM's secret files on
// the host: the content limit plus a page per file.
const SecretsTmpfsBytes = MaxSecretFilesBytes + MaxSecretFiles*4096

// Limits on a VM's secret files.
const (
	MaxSecretFiles       = 16
	MaxSecretFileBytes   = 64 << 10
	MaxSecretFilesBytes  = 256 << 10
	DefaultSecretMode    = 0o400
	secretModePermBits   = 0o777
	maxSecretNameLength  = 64
	secretNameCharacters = `[A-Za-z0-9._-]`
)

// SecretsLabel is the VM label that reports the state of its secret files.
// It is set to SecretsLabelMissing when the VM was given secret files that it
// no longer has, because the daemon restarted or a restart dropped them. The
// label is for reconciliation only and is no authorization signal.
const (
	SecretsLabel        = "nexus.secrets"
	SecretsLabelMissing = "missing"
)

var secretNameRe = regexp.MustCompile(`^` + secretNameCharacters + `{1,64}$`)

// SystemLabels returns the labels Nexus sets on vm, nil for none.
func (vm *VM) SystemLabels() map[string]string {
	if vm.SecretsMissing {
		return map[string]string{SecretsLabel: SecretsLabelMissing}
	}
	return nil
}

// AllLabels returns a copy of vm's labels with the labels Nexus sets added;
// a label Nexus sets replaces the VM's own of the same key. nil for none.
func (vm *VM) AllLabels() map[string]string {
	sys := vm.SystemLabels()
	if len(vm.Labels) == 0 && len(sys) == 0 {
		return nil
	}
	out := make(map[string]string, len(vm.Labels)+len(sys))
	for k, v := range vm.Labels {
		out[k] = v
	}
	for k, v := range sys {
		out[k] = v
	}
	return out
}

// SecretContent is the content of a secret file. It never prints, formats or
// marshals its bytes, so it can't end up in a log line or a response by
// accident; Bytes returns them.
type SecretContent []byte

// Bytes returns the content.
func (c SecretContent) Bytes() []byte { return c }

// String hides the content.
func (c SecretContent) String() string { return "[redacted]" }

// GoString hides the content.
func (c SecretContent) GoString() string { return "[redacted]" }

// Format hides the content in every verb.
func (c SecretContent) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }

// MarshalJSON hides the content.
func (c SecretContent) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// MarshalText hides the content.
func (c SecretContent) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// SecretFile is a file handed to one run of a VM. Its content is held in the
// daemon's memory only: never in the store, the cluster state, logs, events or
// API responses, which show its SecretInfo.
type SecretFile struct {
	Name    string
	Content SecretContent
	Mode    uint32 // permission bits; 0 = DefaultSecretMode
	UID     uint32
	GID     uint32
}

// Info returns what may be shown of f.
func (f SecretFile) Info() SecretInfo {
	return SecretInfo{Name: f.Name, Mode: f.Mode, UID: f.UID, GID: f.GID}
}

// SecretInfo is what is shown of a secret file: never its content or a hash of
// it, which would let anyone check a guessed value.
type SecretInfo struct {
	Name string `json:"name"`
	Mode uint32 `json:"mode"`
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
}

// SecretsOnRestart says what a restart the VM's restart policy or health check
// makes does with its secret files.
type SecretsOnRestart string

const (
	// SecretsDrop starts the VM again without its secret files: a new attempt
	// needs a fresh capability. The default.
	SecretsDrop SecretsOnRestart = "drop"
	// SecretsKeep reuses the daemon's in-memory copy while the daemon runs.
	SecretsKeep SecretsOnRestart = "keep"
)

// NormalizeSecretsOnRestart validates p and fills in the default.
func NormalizeSecretsOnRestart(p SecretsOnRestart) (SecretsOnRestart, error) {
	switch p {
	case "":
		return SecretsDrop, nil
	case SecretsDrop, SecretsKeep:
		return p, nil
	}
	return "", fmt.Errorf("secret_files_on_restart must be %q or %q: %w", SecretsDrop, SecretsKeep, ErrValidation)
}

// NormalizeSecretFiles validates a VM's secret files and fills in the default
// mode. It returns a copy; the content is shared.
func NormalizeSecretFiles(files []SecretFile) ([]SecretFile, error) {
	if len(files) > MaxSecretFiles {
		return nil, fmt.Errorf("secret_files: at most %d files: %w", MaxSecretFiles, ErrValidation)
	}
	out := make([]SecretFile, 0, len(files))
	total := 0
	seen := make(map[string]bool, len(files))
	for i, f := range files {
		if !ValidSecretName(f.Name) {
			return nil, fmt.Errorf("secret_files[%d]: name must be 1 to %d of A-Z a-z 0-9 . _ -, and not . or ..: %w", i, maxSecretNameLength, ErrValidation)
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("secret_files[%d]: duplicate name %q: %w", i, f.Name, ErrValidation)
		}
		seen[f.Name] = true
		if len(f.Content) > MaxSecretFileBytes {
			return nil, fmt.Errorf("secret_files[%d] (%s): at most %d bytes: %w", i, f.Name, MaxSecretFileBytes, ErrValidation)
		}
		total += len(f.Content)
		if total > MaxSecretFilesBytes {
			return nil, fmt.Errorf("secret_files: at most %d bytes in all: %w", MaxSecretFilesBytes, ErrValidation)
		}
		if f.Mode&^secretModePermBits != 0 {
			return nil, fmt.Errorf("secret_files[%d] (%s): mode may have permission bits (0777) only: %w", i, f.Name, ErrValidation)
		}
		if f.Mode == 0 {
			f.Mode = DefaultSecretMode
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b SecretFile) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	return out, nil
}

// ValidSecretName reports whether name may name a secret file.
func ValidSecretName(name string) bool {
	return name != "." && name != ".." && secretNameRe.MatchString(name)
}

// WipeSecretFiles overwrites the files' content in memory.
func WipeSecretFiles(files []SecretFile) {
	for _, f := range files {
		clear(f.Content)
	}
}

// SecretFS delivers secret files to VMs on the host: per VM, a read-only tmpfs
// with the files, which the runtime bind-mounts at SecretsMountPath.
type SecretFS interface {
	// Setup replaces VM vmID's secret files with files and returns the host
	// directory to mount. The caller wipes files once Setup returns.
	Setup(ctx context.Context, vmID string, files []SecretFile) (hostDir string, err error)
	// Teardown removes VM vmID's secret files; it is a no-op without any.
	Teardown(ctx context.Context, vmID string) error
	// Inspect returns what VM vmID's secret files are on the host, and false
	// when it has none.
	Inspect(vmID string) ([]SecretInfo, bool)
	// List returns the VMs that have secret files on the host.
	List() ([]string, error)
}

// WithoutMounts removes the mounts at these container paths from a reused
// spec on Start.
func WithoutMounts(paths ...string) CreateOpt {
	return func(c *CreateConfig) {
		c.RemoveMounts = append(c.RemoveMounts, paths...)
	}
}
