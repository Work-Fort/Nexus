// SPDX-License-Identifier: Apache-2.0

// Package cloudstage holds the pieces of cloud staging that both the node and
// the nexus-stager binary use: the task manifest and the objects the stager
// writes, the per-task step marker lines, the hardened archive unpack, the
// output packer and the pre-signed upload client.
//
// Output archive layout: out.tar.zst holds the files the artifact globs
// matched under "workspace/<path relative to the workspace>" and every
// regular file of the artifacts directory under "artifacts/<path>". The
// index (out.json) lists the same names with their sizes and sha256.
package cloudstage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// ManifestVersion is the only manifest version this package reads and writes.
const ManifestVersion = 1

// Fixed paths inside a cloud task (design 7.4).
const (
	DefaultRoot   = "/nexus"
	ManifestEnv   = "NEXUS_STAGE_MANIFEST_URL"
	WorkDir       = "work"
	ArtifactsDir  = "artifacts"
	BinDir        = "bin"
	ManifestFile  = "manifest.json"
	StagerBinName = "nexus-stager"
)

// Upload methods of a pre-signed upload.
const (
	UploadPOST = "POST" // form policy; Fields are sent as form fields before the file
	UploadPUT  = "PUT"  // plain body; Fields is empty
)

// Upload is a pre-signed upload as it travels in the manifest.
type Upload struct {
	Method string            `json:"method"`
	URL    string            `json:"url"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Validate checks that the upload names a supported method and a URL.
func (u Upload) Validate() error {
	switch u.Method {
	case UploadPOST:
	case UploadPUT:
		if len(u.Fields) > 0 {
			return errors.New("PUT upload must not carry form fields")
		}
	default:
		return fmt.Errorf("unsupported upload method %q", u.Method)
	}
	if !strings.HasPrefix(u.URL, "https://") && !strings.HasPrefix(u.URL, "http://") {
		return errors.New("upload URL must be http or https")
	}
	return nil
}

// Source is the packed source checkout (src.tar.zst).
type Source struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	// MaxBytes caps the unpacked size of the source; 0 means DefaultMaxSourceBytes.
	MaxBytes int64 `json:"max_bytes,omitempty"`
}

// Step is one profile step.
type Step struct {
	Name         string   `json:"name"`
	Argv         []string `json:"argv"`
	TimeoutS     int64    `json:"timeout_s"`
	StatusUpload Upload   `json:"status_upload"`
	// StopGraceS is how long the step may take to exit after SIGTERM when the
	// task is interrupted, before it is killed; 0 means the stager's default. A
	// stager older than this field refuses a manifest that sets it.
	StopGraceS int64 `json:"stop_grace_s,omitempty"`
}

// Timeout returns the step's timeout.
func (s Step) Timeout() time.Duration { return time.Duration(s.TimeoutS) * time.Second }

// StopGrace returns the step's grace after an interruption (0: not set).
func (s Step) StopGrace() time.Duration { return time.Duration(s.StopGraceS) * time.Second }

// Artifacts says what the stager packs after the last step and where it goes.
type Artifacts struct {
	Globs         []string `json:"globs,omitempty"`
	MaxFileBytes  int64    `json:"max_file_bytes"`
	MaxTotalBytes int64    `json:"max_total_bytes"`
	Upload        Upload   `json:"upload"`
	IndexUpload   Upload   `json:"index_upload"`
}

// Manifest is manifest.json, version 1 (design 7.4).
type Manifest struct {
	Version       int               `json:"version"`
	Job           string            `json:"job"`
	TaskName      string            `json:"task_name"`
	Nonce         string            `json:"nonce"`
	StartDeadline time.Time         `json:"start_deadline"`
	Source        Source            `json:"source"`
	Steps         []Step            `json:"steps"`
	Env           map[string]string `json:"env,omitempty"`
	Artifacts     Artifacts         `json:"artifacts"`
}

// DefaultMaxSourceBytes caps the unpacked source when the manifest names no cap.
const DefaultMaxSourceBytes int64 = 4 << 30

// maxManifestBytes bounds how much of a manifest response is read.
const maxManifestBytes = 1 << 20

var (
	nonceRE  = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	envKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Validate checks every field the stager depends on.
func (m *Manifest) Validate() error {
	if m.Version != ManifestVersion {
		return fmt.Errorf("manifest version %d not supported (want %d)", m.Version, ManifestVersion)
	}
	if m.Job == "" || m.TaskName == "" {
		return errors.New("manifest needs job and task_name")
	}
	if !nonceRE.MatchString(m.Nonce) {
		return errors.New("manifest nonce must be 16 to 64 lowercase hex characters")
	}
	if m.StartDeadline.IsZero() {
		return errors.New("manifest needs start_deadline")
	}
	if m.Source.URL == "" || !sha256RE.MatchString(m.Source.SHA256) {
		return errors.New("manifest source needs url and a hex sha256")
	}
	if m.Source.MaxBytes < 0 {
		return errors.New("manifest source max_bytes must not be negative")
	}
	if len(m.Steps) == 0 {
		return errors.New("manifest has no steps")
	}
	for i, s := range m.Steps {
		if len(s.Argv) == 0 || s.Argv[0] == "" {
			return fmt.Errorf("step %d has no argv", i)
		}
		if s.TimeoutS <= 0 {
			return fmt.Errorf("step %d needs a positive timeout_s", i)
		}
		if s.StopGraceS < 0 {
			return fmt.Errorf("step %d stop_grace_s must not be negative", i)
		}
		if err := s.StatusUpload.Validate(); err != nil {
			return fmt.Errorf("step %d status_upload: %w", i, err)
		}
	}
	for k := range m.Env {
		if !envKeyRE.MatchString(k) {
			return fmt.Errorf("invalid env name %q", k)
		}
	}
	a := m.Artifacts
	if a.MaxFileBytes < 0 || a.MaxTotalBytes < 0 {
		return errors.New("artifact caps must not be negative")
	}
	if err := a.Upload.Validate(); err != nil {
		return fmt.Errorf("artifacts upload: %w", err)
	}
	if err := a.IndexUpload.Validate(); err != nil {
		return fmt.Errorf("artifacts index_upload: %w", err)
	}
	for _, g := range a.Globs {
		if err := checkGlob(g); err != nil {
			return err
		}
	}
	return nil
}

// Expired reports whether now is past the start deadline.
func (m *Manifest) Expired(now time.Time) bool { return now.After(m.StartDeadline) }

// EncodeManifest validates m and returns its JSON form.
func EncodeManifest(m *Manifest) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// DecodeManifest reads at most 1 MiB, refuses unknown fields and validates.
func DecodeManifest(r io.Reader) (*Manifest, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if len(data) > maxManifestBytes {
		return nil, errors.New("manifest larger than 1 MiB")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("decode manifest: trailing data after the manifest")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// StepStatus is steps/<i>.json, written by the stager after each step.
type StepStatus struct {
	Index      int       `json:"index"`
	Name       string    `json:"name"`
	ExitCode   int       `json:"exit_code"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	TimedOut   bool      `json:"timed_out,omitempty"`
	// OOMHint is set when the step died of SIGKILL that the stager did not
	// send, the usual sign of the container's memory limit.
	OOMHint bool `json:"oom_hint,omitempty"`
	// Interrupted is set when the step was stopped, or never started, because
	// the task itself was told to stop (a spot reclaim, a drain, a terminate).
	// The exit code is then never 0, even if the step ended cleanly. Signal is
	// what the stager received, for example "SIGTERM".
	Interrupted bool   `json:"interrupted,omitempty"`
	Signal      string `json:"signal,omitempty"`
	Error       string `json:"error,omitempty"`
}

// OutFile is one entry of out.json.
type OutFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// OutIndex is out.json.
type OutIndex struct {
	Files []OutFile `json:"files"`
	// Skipped lists matches left out by a cap or because they were not regular files.
	Skipped []string `json:"skipped,omitempty"`
}

// checkGlob refuses globs that could reach outside the workspace.
func checkGlob(g string) error {
	if g == "" || strings.HasPrefix(g, "/") {
		return fmt.Errorf("artifact glob %q must be relative", g)
	}
	for _, part := range strings.Split(g, "/") {
		if part == ".." {
			return fmt.Errorf("artifact glob %q must not contain ..", g)
		}
	}
	return nil
}
