// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxAdditionalGIDs bounds the supplementary groups a VM may ask for.
const MaxAdditionalGIDs = 64

// ParseUIDGID parses a strict numeric "UID:GID". Both parts are required, so a
// bare "1000" (which would silently mean GID 0) and user names are refused.
func ParseUIDGID(user string) (uid, gid uint32, err error) {
	uidStr, gidStr, ok := strings.Cut(user, ":")
	if !ok {
		return 0, 0, fmt.Errorf("user %q must be numeric UID:GID, e.g. 1000:1000: %w", user, ErrValidation)
	}
	u, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("user %q: UID must be a number: %w", user, ErrValidation)
	}
	g, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("user %q: GID must be a number: %w", user, ErrValidation)
	}
	return uint32(u), uint32(g), nil
}

// ParseImageUser parses an image's numeric USER, "UID" or "UID:GID"; without a
// GID it is 0. A name is refused: only the image's /etc/passwd could resolve it.
func ParseImageUser(user string) (uid, gid uint32, err error) {
	uidStr, gidStr, ok := strings.Cut(user, ":")
	if !ok {
		gidStr = "0"
	}
	u, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", uidStr, err)
	}
	g, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", gidStr, err)
	}
	return uint32(u), uint32(g), nil
}

// ContainerUser is how a VM's container process runs: its user and groups,
// and whether it may run as root.
type ContainerUser struct {
	User            string
	AdditionalGIDs  []uint32
	AllowRoot       bool
	AllowRootReason string
}

// Normalize checks u and returns it with the reason trimmed and the
// additional GIDs deduplicated (in first-seen order). Errors wrap
// ErrValidation.
func (u ContainerUser) Normalize() (ContainerUser, error) {
	u.User = strings.TrimSpace(u.User)
	if u.User != "" {
		if _, _, err := ParseUIDGID(u.User); err != nil {
			return u, err
		}
	}
	u.AllowRootReason = strings.TrimSpace(u.AllowRootReason)
	if u.AllowRoot && u.AllowRootReason == "" {
		return u, fmt.Errorf("allow_root needs a non-empty allow_root_reason: %w", ErrValidation)
	}
	if !u.AllowRoot && u.AllowRootReason != "" {
		return u, fmt.Errorf("allow_root_reason is set but allow_root is false; set allow_root: true to run as root: %w", ErrValidation)
	}
	if len(u.AdditionalGIDs) > 0 {
		gids := make([]uint32, 0, len(u.AdditionalGIDs))
		for _, g := range u.AdditionalGIDs {
			if !slices.Contains(gids, g) {
				gids = append(gids, g)
			}
		}
		if len(gids) > MaxAdditionalGIDs {
			return u, fmt.Errorf("additional_gids: at most %d groups, got %d: %w", MaxAdditionalGIDs, len(gids), ErrValidation)
		}
		u.AdditionalGIDs = gids
	} else {
		u.AdditionalGIDs = nil
	}
	return u, nil
}

// ContainerUser returns how the VM's container process runs.
func (vm *VM) ContainerUser() ContainerUser {
	return ContainerUser{
		User:            vm.User,
		AdditionalGIDs:  slices.Clone(vm.AdditionalGIDs),
		AllowRoot:       vm.AllowRoot,
		AllowRootReason: vm.AllowRootReason,
	}
}

// ContainerUserOpts returns the create options that run a VM's container as u.
// The root check applies: under RootCheckEnforce a container that would run as
// uid 0 is refused unless u.AllowRoot; under RootCheckWarn it runs and is
// logged. policyDenied says the caller's policy limits do not grant
// allow_root (warn mode only). vm names the VM in the logs.
func ContainerUserOpts(u ContainerUser, vm *VM, mode RootCheckMode, policyDenied bool) []CreateOpt {
	return []CreateOpt{
		WithUser(u.User),
		WithAdditionalGIDs(u.AdditionalGIDs),
		WithRootPolicy(RootPolicy{
			Allow:        u.AllowRoot,
			Reason:       u.AllowRootReason,
			Enforce:      mode == RootCheckEnforce,
			PolicyDenied: policyDenied,
			VMName:       vm.Name,
			Owner:        vm.Owner,
		}),
	}
}

// RootCheckMode is how the daemon treats VM containers that run as root
// without an opt-in (the vm-root-check setting).
type RootCheckMode string

const (
	// RootCheckWarn runs them and logs a warning (the default).
	RootCheckWarn RootCheckMode = "warn"
	// RootCheckEnforce refuses them with ErrForbidden.
	RootCheckEnforce RootCheckMode = "enforce"
)

// ParseRootCheckMode parses a vm-root-check value; empty means warn.
func ParseRootCheckMode(s string) (RootCheckMode, error) {
	switch m := RootCheckMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "", RootCheckWarn:
		return RootCheckWarn, nil
	case RootCheckEnforce:
		return RootCheckEnforce, nil
	default:
		return "", fmt.Errorf("vm-root-check %q: want warn or enforce: %w", s, ErrValidation)
	}
}

// HostShareStartCheckMode is how the daemon treats a VM whose owner is no
// longer granted a restricted host share it has, when its container starts or
// is rebuilt (the host-share-start-check setting).
type HostShareStartCheckMode string

const (
	// HostShareStartCheckWarn starts it and logs a warning per refused entry
	// (the default).
	HostShareStartCheckWarn HostShareStartCheckMode = "warn"
	// HostShareStartCheckEnforce refuses the start with ErrShareNotPermitted.
	HostShareStartCheckEnforce HostShareStartCheckMode = "enforce"
)

// ParseHostShareStartCheckMode parses a host-share-start-check value; empty
// means warn.
func ParseHostShareStartCheckMode(s string) (HostShareStartCheckMode, error) {
	switch m := HostShareStartCheckMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "", HostShareStartCheckWarn:
		return HostShareStartCheckWarn, nil
	case HostShareStartCheckEnforce:
		return HostShareStartCheckEnforce, nil
	default:
		return "", fmt.Errorf("host-share-start-check %q: want warn or enforce: %w", s, ErrValidation)
	}
}
