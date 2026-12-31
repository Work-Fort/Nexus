// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"io"
	"net/http"
)

// VMAccess is the set of VMs a caller may act on.
type VMAccess interface {
	// All reports whether it covers every VM.
	All() bool
	// Allows reports whether it covers a VM with this owner and these tags.
	Allows(owner string, tags []string) bool
}

// DriveAccess is the set of drives a caller may act on.
type DriveAccess interface {
	Operator() bool
	Allows(owner string, tags []string) bool
	CoversDriveSelector(owner string, tags []string, all bool) bool
	TouchesDriveSelector(owner string, tags []string, all bool) bool
}

// HostShareAccess is the set of restricted host share entries a caller may attach.
type HostShareAccess interface {
	All() bool
	Allows(entry string) bool
	// Grants lists the scoped grants, "<share>" or "<share>/<subpath>". It is
	// empty when All is true or nothing is granted.
	Grants() []string
}

// ImageAccess is the set of image repositories a caller may use.
type ImageAccess interface {
	// All reports whether no image_scope limits the caller.
	All() bool
	// AllowsRef reports whether the image reference is covered.
	AllowsRef(ref string) bool
	// Repositories lists the repositories that a limited caller may use.
	Repositories() string
}

// AppPolicy is the authorization policy as the application layer consults it.
// A value is never nil: OpenPolicy stands for "no policy binds this request".
type AppPolicy interface {
	// Bound reports whether a policy is in force.
	Bound() bool
	CheckCapability(p Principal, capability string) (bool, string)
	EffectiveLimits(p Principal) (NexusPolicyLimits, bool)
	MayActFor(caller Principal, requested string) bool

	DriveAccess(p Principal, caps ...string) DriveAccess
	DriveSnapshotAdminAccess(p Principal) DriveAccess
	IsDriveOperator(p Principal) bool
	CheckNewDrive(p Principal, owner string, tags []string) error

	HostShareAccess(p Principal) HostShareAccess
	HostShareAccessForOwner(owner string) HostShareAccess
	// HostShareAccessForOwnerEnforced is HostShareAccessForOwner for
	// host-share-start-check: enforce. It fails closed: a missing owner, an
	// owner that is a pattern ("*", "group:...") rather than a subject, and
	// every owner when no policy or no nexus rule is in force get no
	// restricted share.
	HostShareAccessForOwnerEnforced(owner string) HostShareAccess

	VMSecretAccess(p Principal) VMAccess
	VMActionAccess(p Principal, caps ...string) VMAccess
	VMGrantedAccess(p Principal, caps ...string) VMAccess
	VMExecAccess(p Principal, ref string) VMAccess
	VMLaunchAccess(p Principal, ref string) VMAccess
	VMLogAccess(p Principal) VMAccess
	// ImageAccess is the image repositories p may import or run.
	ImageAccess(p Principal) ImageAccess
	// PrivateImageAccess is the possibly private (credential-backed) image
	// repositories p may run. Unlike ImageAccess it denies by default: only
	// a covering image_scope, "*" or node:admin, or an exempt principal
	// grants access.
	PrivateImageAccess(p Principal) ImageAccess
	CheckNewVM(p Principal, owner string, tags []string) error
	CheckTagChange(p Principal, before, after []string) error
}

// OpenPolicy is the AppPolicy in force when no policy is configured or none
// binds the request: everything is allowed, except that a device-peer
// principal is granted nothing.
type OpenPolicy struct{}

type openAccess struct{ all bool }

func (a openAccess) All() bool                                       { return a.all }
func (a openAccess) Operator() bool                                  { return a.all }
func (a openAccess) Allows(string, []string) bool                    { return a.all }
func (a openAccess) CoversDriveSelector(string, []string, bool) bool { return a.all }
func (a openAccess) TouchesDriveSelector(string, []string, bool) bool {
	return a.all
}

// NoVMAccess covers no VM.
func NoVMAccess() VMAccess { return openAccess{} }

type openShares struct{}

func (openShares) All() bool          { return true }
func (openShares) Allows(string) bool { return true }
func (openShares) Grants() []string   { return nil }

type noShares struct{}

func (noShares) All() bool          { return false }
func (noShares) Allows(string) bool { return false }
func (noShares) Grants() []string   { return nil }

// Bound implements AppPolicy.
func (OpenPolicy) Bound() bool { return false }

// CheckCapability implements AppPolicy.
func (OpenPolicy) CheckCapability(p Principal, _ string) (bool, string) {
	if p.AuthMethod == AuthMethodDevicePeer {
		return false, "device-peer principals are granted nothing by policy"
	}
	return true, "no policy configured"
}

// EffectiveLimits implements AppPolicy.
func (OpenPolicy) EffectiveLimits(Principal) (NexusPolicyLimits, bool) {
	return OpenLimits(), false
}

// MayActFor implements AppPolicy.
func (OpenPolicy) MayActFor(Principal, string) bool { return true }

// DriveAccess implements AppPolicy.
func (OpenPolicy) DriveAccess(Principal, ...string) DriveAccess { return openAccess{all: true} }

// DriveSnapshotAdminAccess implements AppPolicy.
func (OpenPolicy) DriveSnapshotAdminAccess(Principal) DriveAccess { return openAccess{all: true} }

// IsDriveOperator implements AppPolicy.
func (OpenPolicy) IsDriveOperator(Principal) bool { return true }

// CheckNewDrive implements AppPolicy.
func (OpenPolicy) CheckNewDrive(Principal, string, []string) error { return nil }

// HostShareAccess implements AppPolicy.
func (OpenPolicy) HostShareAccess(Principal) HostShareAccess { return openShares{} }

// HostShareAccessForOwner implements AppPolicy.
func (OpenPolicy) HostShareAccessForOwner(string) HostShareAccess { return openShares{} }

// HostShareAccessForOwnerEnforced implements AppPolicy. Without a policy no
// owner's grants can be resolved, so no restricted share is allowed.
func (OpenPolicy) HostShareAccessForOwnerEnforced(string) HostShareAccess { return noShares{} }

// VMSecretAccess implements AppPolicy.
func (OpenPolicy) VMSecretAccess(Principal) VMAccess { return openAccess{all: true} }

// VMActionAccess implements AppPolicy.
func (OpenPolicy) VMActionAccess(Principal, ...string) VMAccess { return openAccess{all: true} }

// VMGrantedAccess implements AppPolicy.
func (OpenPolicy) VMGrantedAccess(Principal, ...string) VMAccess { return openAccess{all: true} }

// VMExecAccess implements AppPolicy.
func (OpenPolicy) VMExecAccess(p Principal, _ string) VMAccess {
	return openAccess{all: p.AuthMethod != AuthMethodDevicePeer}
}

// VMLaunchAccess implements AppPolicy.
func (OpenPolicy) VMLaunchAccess(p Principal, _ string) VMAccess {
	return openAccess{all: p.AuthMethod != AuthMethodDevicePeer}
}

// VMLogAccess implements AppPolicy.
func (OpenPolicy) VMLogAccess(Principal) VMAccess { return openAccess{all: true} }

type openImages struct{}

func (openImages) All() bool             { return true }
func (openImages) AllowsRef(string) bool { return true }
func (openImages) Repositories() string  { return "" }

// ImageAccess implements AppPolicy.
func (OpenPolicy) ImageAccess(Principal) ImageAccess { return openImages{} }

// PrivateImageAccess implements AppPolicy.
func (OpenPolicy) PrivateImageAccess(Principal) ImageAccess { return openImages{} }

// CheckNewVM implements AppPolicy.
func (OpenPolicy) CheckNewVM(Principal, string, []string) error { return nil }

// CheckTagChange implements AppPolicy.
func (OpenPolicy) CheckTagChange(Principal, []string, []string) error { return nil }

// PeerEndpoints sends requests to the other nodes of the cluster over their
// configured links.
type PeerEndpoints interface {
	// Known reports whether peer has a configured endpoint.
	Known(peer string) bool
	// DoOnce sends a request whose body cannot be replayed and returns the
	// response and the base URL used.
	DoOnce(ctx context.Context, client *http.Client, peer, method, path string, body io.Reader, contentType string) (*http.Response, string, error)
}

// CDIResolver looks up CDI devices on this host.
type CDIResolver interface {
	// Present reports whether name is defined by a CDI spec in dirs; nil dirs
	// means the standard directories.
	Present(dirs []string, name string) bool
}
