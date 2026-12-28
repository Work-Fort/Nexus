// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Defaults of a HealthCheck. They are patient, because a restart interrupts
// whatever the VM is doing.
const (
	DefaultHealthIntervalSec         = 30
	DefaultHealthTimeoutSec          = 10
	DefaultHealthStartPeriodSec      = 120
	DefaultHealthFailureThreshold    = 5
	DefaultHealthTimeoutThresholdSec = 600
	DefaultHealthMaxRestarts         = 3
)

// MaxRestartTries is the highest limit on automatic restarts.
const MaxRestartTries = 1000

// HealthCheck is a VM's optional health check: either an HTTP GET or a command.
// A VM that keeps failing it is restarted, a limited number of times.
type HealthCheck struct {
	HTTP    *HTTPHealthCheck `json:"http,omitempty" doc:"Send an HTTP GET to the VM; a 2xx status is healthy. Set this or command"`
	Command []string         `json:"command,omitempty" doc:"Run this in the VM as its main process's user; exit code 0 is healthy. Set this or http"`
	// FailureExitCodes are the exit codes of Command that mean the VM is broken.
	// Any other non-zero code means the check itself is.
	FailureExitCodes []int `json:"failure_exit_codes,omitempty" doc:"Exit codes of command that count as failures; any other non-zero code is reported as an error of the check and never restarts the VM (default: all except 126 and 127)"`
	IntervalSec      int   `json:"interval_sec,omitempty" doc:"Seconds between the end of a check and the next one (default 30)"`
	TimeoutSec       int   `json:"timeout_sec,omitempty" doc:"Seconds to wait for an answer (default 10)"`
	StartPeriodSec   int   `json:"start_period_sec,omitempty" doc:"Seconds after a start in which failures do not count (default 120)"`
	FailureThreshold int   `json:"failure_threshold,omitempty" doc:"Failures without a healthy answer in between before the VM is restarted; timeouts do not count (default 5)"`
	// TimeoutThresholdSec is separate from FailureThreshold because a VM that
	// does not answer in time may only be busy.
	TimeoutThresholdSec int `json:"timeout_threshold_sec,omitempty" doc:"Seconds of timeouts without a healthy answer in between before the VM is restarted (default 600)"`
	MaxRestarts         int `json:"max_restarts,omitempty" doc:"Restarts without recovering before Nexus gives up and leaves the VM running (default 3; must be unset with observe_only)"`
	// ObserveOnly runs the check for its state and events only: Nexus never
	// restarts the VM for its health. Crash restarts are unaffected.
	ObserveOnly bool `json:"observe_only,omitempty" doc:"Only report the VM's health in its state and events; never restart it for its health. max_restarts must then be unset"`
}

// HTTPHealthCheck is the HTTP form of a HealthCheck.
type HTTPHealthCheck struct {
	Port int    `json:"port" doc:"Port on the VM's own address"`
	Path string `json:"path,omitempty" doc:"Path, with an optional query (default /)"`
}

// Normalize returns a copy of c with defaults filled in, or an ErrValidation.
func (c *HealthCheck) Normalize() (*HealthCheck, error) {
	bad := func(format string, args ...any) (*HealthCheck, error) {
		return nil, fmt.Errorf("health_check: "+format+": %w", append(args, ErrValidation)...)
	}
	n := *c
	if n.ObserveOnly && n.MaxRestarts != 0 {
		return bad("max_restarts can't be combined with observe_only")
	}
	if (n.HTTP != nil) == (len(n.Command) > 0) {
		return bad("set exactly one of http and command")
	}
	if n.HTTP != nil {
		h := *n.HTTP
		if h.Path == "" {
			h.Path = "/"
		}
		if h.Port < 1 || h.Port > 65535 {
			return bad("http.port must be between 1 and 65535")
		}
		if u, err := url.ParseRequestURI(h.Path); err != nil || u.Host != "" || h.Path[0] != '/' ||
			strings.ContainsAny(h.Path, "# ") || len(h.Path) > 2048 {
			return bad("http.path %q is not an absolute path", h.Path)
		}
		n.HTTP = &h
		if len(n.FailureExitCodes) > 0 {
			return bad("failure_exit_codes needs command")
		}
	} else {
		if n.Command[0] == "" {
			return bad("command is empty")
		}
		for _, a := range n.Command {
			if strings.ContainsRune(a, 0) {
				return bad("command contains a NUL character")
			}
		}
		for _, code := range n.FailureExitCodes {
			if code < 1 || code > 255 {
				return bad("failure_exit_codes must be between 1 and 255")
			}
		}
		n.Command = slices.Clone(n.Command)
		n.FailureExitCodes = slices.Clone(n.FailureExitCodes)
	}
	for _, f := range []struct {
		name     string
		v        *int
		def, max int
	}{
		{"interval_sec", &n.IntervalSec, DefaultHealthIntervalSec, 3600},
		{"timeout_sec", &n.TimeoutSec, DefaultHealthTimeoutSec, 600},
		{"start_period_sec", &n.StartPeriodSec, DefaultHealthStartPeriodSec, 86400},
		{"failure_threshold", &n.FailureThreshold, DefaultHealthFailureThreshold, 1000},
		{"timeout_threshold_sec", &n.TimeoutThresholdSec, DefaultHealthTimeoutThresholdSec, 86400},
		{"max_restarts", &n.MaxRestarts, DefaultHealthMaxRestarts, MaxRestartTries},
	} {
		if f.v == &n.MaxRestarts && n.ObserveOnly {
			continue // stays 0: the VM is never restarted for its health
		}
		if *f.v == 0 {
			*f.v = f.def
		}
		if *f.v < 1 || *f.v > f.max {
			return bad("%s must be between 1 and %d", f.name, f.max)
		}
	}
	if n.TimeoutThresholdSec <= n.TimeoutSec {
		return bad("timeout_threshold_sec must be longer than timeout_sec")
	}
	return &n, nil
}

// IsFailureExitCode reports whether a non-zero exit code of Command means that
// the VM is unhealthy, rather than that the check could not do its job. By
// default that is any code but 126 and 127, with which shells report a command
// that can't be run.
func (c *HealthCheck) IsFailureExitCode(code int) bool {
	if len(c.FailureExitCodes) > 0 {
		return slices.Contains(c.FailureExitCodes, code)
	}
	return code != 126 && code != 127
}

// HealthState is the state of a running VM's health check.
type HealthState string

const (
	HealthStateStarting  HealthState = "starting"  // no healthy answer since the start yet
	HealthStateHealthy   HealthState = "healthy"   // answered, and no threshold reached since
	HealthStateUnhealthy HealthState = "unhealthy" // a threshold was reached
	HealthStateError     HealthState = "error"     // the check could not be carried out
)

// HealthStatus is what Nexus knows about a VM's health. It survives daemon
// restarts.
type HealthStatus struct {
	State HealthState `json:"state,omitempty"`
	// Restarts counts the health restarts since the VM last recovered.
	Restarts int `json:"restarts,omitempty"`
	// GaveUp is set once Restarts reached the limit and the VM is still
	// unhealthy. It is then no longer restarted.
	GaveUp        bool      `json:"gave_up,omitempty"`
	LastFailure   string    `json:"last_failure,omitempty"`
	LastFailureAt time.Time `json:"last_failure_at,omitzero"`
	// LastError says why the check could not be carried out, in state error.
	LastError string `json:"last_error,omitempty"`
	// Restarting is set from before a health restart stops the VM until it runs
	// again, so that a new daemon process finishes the restart.
	Restarting bool `json:"restarting,omitempty"`
}

// HealthState returns the state of the VM's health check, or "" if it has none
// or is not running.
func (vm *VM) HealthState() HealthState {
	switch {
	case vm.HealthCheck == nil || vm.State != VMStateRunning:
		return ""
	case vm.Health.State == "":
		return HealthStateStarting
	default:
		return vm.Health.State
	}
}

// ValidateRestartMaxTries checks a VM's restart_max_tries; 0 means no limit.
func ValidateRestartMaxTries(n int) error {
	if n < 0 || n > MaxRestartTries {
		return fmt.Errorf("restart_max_tries must be between 0 and %d: %w", MaxRestartTries, ErrValidation)
	}
	return nil
}
