// SPDX-License-Identifier: Apache-2.0

// Package vmguard applies the caller's VM scopes to requests that this host
// forwards to another one. The receiving host runs them as a trusted peer and
// cannot know who sent them, so the check has to happen before forwarding.
package vmguard

import (
	"net/http"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

type routeKind int

const (
	routeOther  routeKind = iota // not about a VM
	routeRead                    // reads VMs; responses may carry an environment
	routeLogs                    // reads one VM's logs
	routeAction                  // acts on one VM
	routeTags                    // replaces one VM's tags
	routeHealth                  // sets one VM's health check, which may run a command
	routeRemote                  // needs the caller's identity on the receiving host
	routeTokens                  // mints or revokes one VM's exec tokens
)

// Route is what a request path and method do to VMs.
type Route struct {
	kind routeKind
	// ref names the VM and rest is the path below it.
	ref  string
	rest []string
	// caps are the capabilities of which the caller needs one.
	caps []string
	// launchAll marks a request that also needs vm:launch, with no
	// vm_scope, because it acts on VMs that the receiving host can't check
	// for the caller (rolling a drive back changes the data of the VMs it
	// is attached to).
	launchAll bool
	// console marks a read that runs commands.
	console bool
	// opaque responses are passed on unread: they carry no VM record.
	opaque bool
	// creates says where the settings of the VM that r creates are, if any.
	creates createsVM
	// changes marks a request that stops, changes or deletes the VM, which the
	// identity that runs in it may not do.
	changes bool
	// attachment is "drives" or "devices" for a request that attaches one to
	// a VM or detaches it; ref then names the drive or device.
	attachment string
	attach     bool
	// imageBody marks a request whose body names the image a VM is to run.
	imageBody bool
	// preview marks a request to a VM's preview endpoint: it needs a rule that
	// grants caps, and the path below the proxy keeps its escapes.
	preview bool
	// mint marks a routeTokens request that also needs vm:exec.
	mint bool
}

// ParseRoute classifies a request by its decoded path.
func ParseRoute(method, path string) Route {
	read := method == http.MethodGet || method == http.MethodHead
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segs) < 2 || segs[0] != "v1" {
		return Route{}
	}
	switch segs[1] {
	case "drives", "devices":
		if read {
			return Route{}
		}
		r := Route{kind: routeRemote, caps: []string{"device:attach"}}
		if segs[1] == "drives" {
			r.caps = []string{"drive:create"}
		} else if len(segs) == 2 && method == http.MethodPost {
			// Defining a host device chooses the host path: node admins only.
			r.caps = []string{auth.CapNodeAdmin}
		}
		if len(segs) == 4 && method == http.MethodPost && (segs[3] == "attach" || segs[3] == "detach") {
			r.ref, r.attachment, r.attach, r.changes = segs[2], segs[1], segs[3] == "attach", true
		}
		if segs[1] == "drives" && len(segs) == 4 && method == http.MethodPut && segs[3] == "snapshot-space" {
			r.caps = []string{auth.CapDriveSnapshotAdmin}
		}
		return r
	case "drive-snapshots":
		if read {
			return Route{}
		}
		r := Route{kind: routeRemote, caps: []string{"drive:create"}}
		if len(segs) > 2 && (method == http.MethodDelete || method == http.MethodPatch) {
			r.caps = []string{auth.CapDriveSnapshotAdmin}
		}
		if len(segs) == 4 && segs[3] == "rollback" {
			// Rolling a drive back also needs vm:launch on every VM it is
			// attached to.
			r.launchAll = true
		}
		return r
	case "drive-snapshot-schedules":
		if read {
			return Route{}
		}
		return Route{kind: routeRemote, caps: []string{auth.CapDriveSnapshotAdmin}}
	case "keyed":
		// Keyed creates and conditional cleanup (keyed_create_api.proto).
		// The receiving host checks the caller like the plain routes.
		if read || len(segs) < 3 {
			return Route{}
		}
		switch {
		case segs[2] == "drives":
			return Route{kind: routeRemote, caps: []string{"drive:create"}}
		case segs[2] == "vms" && len(segs) == 3:
			return Route{kind: routeRemote, caps: []string{"vm:launch"}, creates: createsFromBody}
		case segs[2] == "vms" && len(segs) == 5 && segs[4] == "conditional-delete" && method == http.MethodPost:
			// Like DELETE /v1/vms/{id}: the caller's vm_scope must cover it.
			return Route{kind: routeAction, ref: segs[3], rest: []string{"conditional-delete"}, caps: []string{"vm:delete"}, changes: true}
		case segs[2] == "vms":
			return Route{kind: routeRemote, caps: []string{"vm:delete"}}
		}
		return Route{}
	case "templates", "networks":
		if read {
			return Route{}
		}
		return Route{kind: routeRemote, caps: []string{"vm:launch"}}
	case "vms":
	default:
		return Route{}
	}

	if len(segs) == 2 || segs[2] == "" {
		if read {
			return Route{kind: routeRead}
		}
		return Route{kind: routeRemote, caps: []string{"vm:launch"}, creates: createsFromBody}
	}
	r := Route{ref: segs[2], rest: segs[3:]}
	if len(r.rest) == 0 && r.ref == "events" && read {
		return Route{} // events carry only names and states
	}
	if len(r.rest) == 0 && r.ref == "import" && method == http.MethodPost {
		return Route{kind: routeRemote, caps: []string{"vm:launch"}, creates: createsFromArchive}
	}

	if auth.IsVMPreviewPath(path) {
		// Whatever the method and the path below it, this only reaches the
		// VM's preview endpoint. It leaves the VM as it is.
		r.kind, r.caps, r.opaque, r.preview = routeAction, []string{auth.CapVMPreview}, true, true
		return r
	}

	is := func(want ...string) bool { return slices.Equal(r.rest, want) }
	switch {
	case is("console"), read && is("exec", "stream"): // WebSockets that run commands
		r.kind, r.caps, r.console, r.opaque = routeAction, []string{"vm:exec"}, true, true
	case is("logs") && read:
		r.kind, r.opaque = routeLogs, true
	case read && len(r.rest) >= 3 && slices.Contains(r.rest[:len(r.rest)-2], "endpoints") && r.rest[len(r.rest)-1] == "metrics":
		// Scraping a metrics endpoint through Nexus: the metrics-only right,
		// limited to the VMs in its scope. It leaves the VM as it is.
		r.kind, r.caps, r.opaque = routeAction, []string{auth.CapVMMetrics}, true
		return r
	case read:
		r.kind = routeRead
	case is("exec"), is("exec", "stream"):
		r.kind, r.caps, r.opaque = routeAction, []string{"vm:exec"}, true
	case is("heartbeat"):
		r.kind, r.caps = routeAction, []string{"vm:launch", "vm:exec"}
	case is("hold"):
		// Holding and releasing (DELETE) need the same capability as start and stop.
		r.kind, r.caps = routeAction, []string{"vm:launch"}
	case len(r.rest) > 0 && r.rest[0] == "exec-tokens":
		r.kind, r.caps, r.opaque = routeTokens, []string{"vm:launch"}, true
		r.mint = method != http.MethodDelete
		return r
	case method == http.MethodDelete:
		r.kind, r.caps = routeAction, []string{"vm:delete"}
	case is("owner") && method == http.MethodPut:
		// Reassigning a VM's owner is for operators only. Forwarding must
		// never lend the caller this host's peer identity: a caller without
		// node:admin over every VM is refused here.
		r.kind, r.caps = routeRemote, []string{auth.CapNodeAdmin}
		return r
	case is("tags"):
		r.kind, r.caps = routeTags, []string{"vm:launch"}
	case is("health-check"):
		r.kind, r.caps = routeHealth, []string{"vm:launch"}
	case len(r.rest) == 3 && r.rest[0] == "snapshots" && r.rest[2] == "clone":
		// The clone would belong to the peer, not to the caller.
		r.kind, r.caps, r.creates = routeRemote, []string{"vm:launch"}, createsFromVM
	case is("image"), is("migrate"):
		r.kind, r.caps, r.creates = routeAction, []string{"vm:launch"}, createsFromVM
		r.imageBody = is("image")
	default:
		r.kind, r.caps, r.opaque = routeAction, []string{"vm:launch"}, is("export")
	}
	switch r.kind {
	case routeAction, routeTags, routeHealth:
		// Running commands, a heartbeat, an export and a new snapshot leave
		// the VM as it is.
		r.changes = !(r.console || is("exec") || is("exec", "stream") || is("heartbeat") || is("export") || (is("snapshots") && method == http.MethodPost))
	}
	return r
}

// Access returns the VMs on which p may perform r. ok is false when r does not
// act on a VM or read its secrets.
func (r Route) Access(pe *auth.PolicyEngine, p auth.Principal) (access auth.VMAccess, ok bool) {
	switch {
	case r.kind == routeLogs:
		return pe.VMLogAccess(p), true
	case r.preview && p.IsOIDC():
		return auth.VMAccess{}, true // previews are for services only
	case r.preview:
		return pe.VMGrantedAccess(p, r.caps...), true
	case len(r.caps) > 0:
		return pe.VMActionAccess(p, r.caps...), true
	}
	return auth.AllVMs(), false
}
