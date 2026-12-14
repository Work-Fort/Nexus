// SPDX-License-Identifier: Apache-2.0

// Package domain defines the core types and port interfaces for Nexus.
// This package has zero dependencies on infrastructure — it defines
// what the system does, not how.
package domain

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var hostShareNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// HostShare configures an operator-allowlisted host path exposed to VMs by name.
// By default mounts are read-only (Writable == false) with nosuid,nodev; setting
// Writable to true opts into read-write sharing across VMs while keeping nosuid,nodev.
type HostShare struct {
	Name          string `json:"name"`
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path"`
	AutoAttach    bool   `json:"auto_attach,omitempty"`
	Writable      bool   `json:"writable,omitempty"`
}

// ValidateHostShare checks that a configured HostShare has a safe name and clean absolute paths.
func ValidateHostShare(s HostShare) error {
	name := strings.TrimSpace(s.Name)
	if !hostShareNameRe.MatchString(name) {
		return fmt.Errorf("host share name %q must match %s: %w", s.Name, hostShareNameRe.String(), ErrValidation)
	}
	if err := validateSharePath("host_path", s.HostPath); err != nil {
		return err
	}
	if err := validateSharePath("container_path", s.ContainerPath); err != nil {
		return err
	}
	cleaned := filepath.Clean(strings.TrimSpace(s.ContainerPath))
	switch cleaned {
	case "/", "/etc/resolv.conf", "/nexus-init.sh", "/sys/fs/cgroup":
		return fmt.Errorf("host share %q container_path %q collides with reserved path: %w", name, cleaned, ErrValidation)
	}
	return nil
}

func validateSharePath(field, raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("host share %s %q must be an absolute path: %w", field, raw, ErrValidation)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("host share %s %q must not contain '..': %w", field, raw, ErrValidation)
		}
	}
	return nil
}

// VMState represents the lifecycle state of a VM.
type VMState string

const (
	VMStateCreated VMState = "created"
	VMStateRunning VMState = "running"
	VMStateStopped VMState = "stopped"
)

// RestartPolicy controls when a VM is automatically (re)started.
type RestartPolicy string

const (
	RestartPolicyNone   RestartPolicy = "none"
	RestartPolicyOnBoot RestartPolicy = "on-boot"
	RestartPolicyAlways RestartPolicy = "always"
)

// ValidRestartPolicy returns true if p is a recognized restart policy.
func ValidRestartPolicy(p RestartPolicy) bool {
	return p == RestartPolicyNone || p == RestartPolicyOnBoot || p == RestartPolicyAlways
}

// RestartStrategy controls the timing of automatic restarts.
type RestartStrategy string

const (
	RestartStrategyImmediate RestartStrategy = "immediate"
	RestartStrategyBackoff   RestartStrategy = "backoff"
	RestartStrategyFixed     RestartStrategy = "fixed"
)

// ValidRestartStrategy returns true if s is a recognized restart strategy.
func ValidRestartStrategy(s RestartStrategy) bool {
	return s == RestartStrategyImmediate || s == RestartStrategyBackoff || s == RestartStrategyFixed
}

// Exit reasons recorded on a VM when its main process stops.
const (
	ExitReasonExited  = "exited"  // the main process exited with code 0
	ExitReasonCrashed = "crashed" // the main process exited with a non-zero code
	ExitReasonStopped = "stopped" // the VM was stopped through the API
)

// ExitReasonForCode maps a main-process exit code to exited or crashed.
func ExitReasonForCode(code int) string {
	if code == 0 {
		return ExitReasonExited
	}
	return ExitReasonCrashed
}

// TagDoNotReap marks a persistent VM that the idle / max-duration reaper
// skips. Policy-bound principals may only set it within their persistent
// sub-ceiling (allow_do_not_reap, max_persistent_*).
const TagDoNotReap = "do-not-reap"

// HasTag reports whether tags contains tag.
func HasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

// VM represents a managed virtual machine / container.
type VM struct {
	ID              string
	NodeID          string
	Owner           string
	Name            string
	Tags            []string
	State           VMState
	Image           string
	Runtime         string
	IP              string
	Gateway         string
	NetNSPath       string
	NetworkID       string
	DNSConfig       *DNSConfig
	RootSize        int64 // bytes, 0 = unlimited
	Cores           int
	MemoryGiB       int
	IdleTimeoutSec  int    // 0 = disabled
	MaxDurationSec  int    // 0 = disabled
	StoppedTTLSec   int    // delete this long after stopping; 0 = disabled
	LastExitCode    *int   // exit code of the main process's last exit, nil = unknown
	ExitReason      string // why the VM last stopped: exited, crashed, stopped; empty = n/a
	Shell           string // default shell for console, empty = /bin/sh
	RestartPolicy   RestartPolicy
	RestartStrategy RestartStrategy
	Init            bool              // whether init injection is enabled
	TemplateID      string            // reference to provisioning template
	ScriptOverride  string            // per-VM script override, empty = use template
	Env             map[string]string // user-settable environment variables
	Shares          []string          // allowlisted read-only host share names attached to this VM
	CreatedAt       time.Time
	StartedAt       *time.Time
	StoppedAt       *time.Time
}

// CreateVMParams holds parameters for creating a new VM.
type CreateVMParams struct {
	Owner           string
	Name            string
	Tags            []string
	Image           string
	Runtime         string
	NetworkID       string
	DNSConfig       *DNSConfig
	RootSize        int64 // bytes, 0 = unlimited
	Cores           int
	MemoryGiB       int
	IdleTimeoutSec  int
	MaxDurationSec  int
	StoppedTTLSec   int    // delete this long after stopping; 0 = default
	Shell           string // default shell for console, empty = /bin/sh
	RestartPolicy   RestartPolicy
	RestartStrategy RestartStrategy
	Init            bool              // opt-in init injection
	TemplateName    string            // optional explicit template, empty = auto-detect
	Env             map[string]string // user-settable environment variables
	Shares          []string          // allowlisted read-only host share names to attach
}

// ExecResult holds the output of a command executed inside a VM.
type ExecResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// VMFilter constrains VM list queries.
type VMFilter struct {
	NodeID   string   // owning cluster node id
	Tags     []string // tags to match
	TagMatch string   // "all" (default, AND) or "any" (OR)
}

// Sentinel errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidState  = errors.New("invalid state transition")
	ErrValidation    = errors.New("validation error")
	ErrForbidden     = errors.New("forbidden")
	ErrUnavailable   = errors.New("service unavailable")
)
