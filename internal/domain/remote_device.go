// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Remote devices are physical devices attached to a client machine (for example
// an Android phone on a desktop's USB port) and bridged to Nexus over an
// outbound reverse tunnel. They are separate from the host /dev/* devices in
// the Device table: they live only while their tunnel is connected, and a
// lease on one lives only as long as its VM, job, TTL and tunnel.

// RemoteDeviceKindADB is the kind of an Android device bridged as ADB.
const RemoteDeviceKindADB = "adb"

// RemoteDeviceEnvPrefix prefixes the environment variable that tells a VM or
// job where its leased device is reachable (NEXUS_DEVICE_ADB=<host>:<port>).
const RemoteDeviceEnvPrefix = "NEXUS_DEVICE_"

var remoteDeviceKindRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// RemoteDevice is a device registered by a connected tunnel.
type RemoteDevice struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Serial      string    `json:"serial"`
	Label       string    `json:"label,omitempty"`
	Owner       string    `json:"owner"`
	ConnectedAt time.Time `json:"connected_at"`
	// Busy is the client's advisory report that another process on its host
	// holds the device. Selectors prefer devices that are not busy, but a
	// busy device can still be leased: the report may be stale.
	Busy bool `json:"busy,omitempty"`
	// SessionOnly: who may use the device is in the session grants its owner
	// gives this one registration, never in standing grants.
	SessionOnly bool               `json:"session_only,omitempty"`
	Lease       *RemoteDeviceLease `json:"lease"`
}

// SessionDeviceGrants is the whole list of who, besides its owner, may use one
// session-only device. It is never stored. Treat a shared value as read-only.
type SessionDeviceGrants struct {
	// AgentIDs and TeamIDs are canonical IDs, never names.
	AgentIDs []string
	TeamIDs  []string
}

// Empty reports whether g allows nobody.
func (g *SessionDeviceGrants) Empty() bool {
	return g == nil || len(g.AgentIDs)+len(g.TeamIDs) == 0
}

// Reasons of an allowed session-grant check.
const (
	ReasonSessionAgent = "session_agent"
	ReasonSessionTeam  = "session_team"
)

// IsSessionGrantReason reports whether reason allows a session-grant check. An
// authorizer that doesn't know session grants answers from its stored grants,
// with another reason: that is a denial.
func IsSessionGrantReason(reason string) bool {
	return reason == ReasonSessionAgent || reason == ReasonSessionTeam
}

// RemoteDeviceLease is an exclusive, ephemeral claim on a remote device.
type RemoteDeviceLease struct {
	LeaseID  string `json:"lease_id"`
	DeviceID string `json:"device_id"`
	Kind     string `json:"-"`
	Lessee   string `json:"lessee,omitempty"`
	// LentBy is the device's owner when the owner lent it.
	LentBy    string     `json:"lent_by,omitempty"`
	VMID      string     `json:"vm_id,omitempty"`
	JobID     string     `json:"job_id,omitempty"`
	LeasedAt  time.Time  `json:"leased_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// UntilRevoked is a lease without a deadline, by the lender's explicit
	// choice; ExpiresAt is then nil. A lease with neither has a duration
	// bounded only by its session (for example a VM run) and is never
	// reported as until_revoked.
	UntilRevoked bool   `json:"until_revoked,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	// LastStreamClose is why the most recent stream of the lease ended; it is
	// cleared when a later stream of the lease becomes ready.
	LastStreamClose *RemoteDeviceStreamClose `json:"last_stream_close,omitempty"`
}

// Sides that end a remote device stream.
const (
	// RemoteDeviceStreamSideClient: the tunnel client closed the stream.
	RemoteDeviceStreamSideClient = "client"
	// RemoteDeviceStreamSideTCP: the TCP connection to the lease's listener
	// ended.
	RemoteDeviceStreamSideTCP = "tcp"
	// RemoteDeviceStreamSideBridge: Nexus ended the stream.
	RemoteDeviceStreamSideBridge = "bridge"
)

// MaxRemoteDeviceStreamCloseReason caps the stored reason of a stream close,
// in bytes.
const MaxRemoteDeviceStreamCloseReason = 256

// RemoteDeviceStreamClose says why and by which side a stream ended.
type RemoteDeviceStreamClose struct {
	Reason   string    `json:"reason"`
	Side     string    `json:"side"`
	ClosedAt time.Time `json:"closed_at"`
}

// RemoteDeviceSelector picks a connected device to lease. An empty Serial
// takes any free device of the kind and owner; an empty Owner matches every
// owner.
type RemoteDeviceSelector struct {
	Kind   string `json:"kind"`
	Owner  string `json:"owner,omitempty"`
	Serial string `json:"serial,omitempty"`
	// At most one of UntilRevoked, TTL and ExpiresAt says how long the
	// lease lasts. None keeps a create-time lease bound to its VM run or
	// job, never until_revoked.
	UntilRevoked bool          `json:"until_revoked,omitempty"`
	TTL          time.Duration `json:"ttl,omitempty"`
	ExpiresAt    time.Time     `json:"expires_at,omitzero"`
}

// ValidateRemoteDeviceKind checks that kind is a lowercase identifier.
func ValidateRemoteDeviceKind(kind string) error {
	if !remoteDeviceKindRE.MatchString(kind) {
		return fmt.Errorf("remote device kind %q: lowercase letters, digits and '_', starting with a letter, at most 32: %w", kind, ErrValidation)
	}
	return nil
}

// ValidateRemoteDeviceSelectors checks sels: each names a valid kind and at
// most one selector asks for each kind, so every kind has one env variable.
func ValidateRemoteDeviceSelectors(sels []RemoteDeviceSelector) error {
	if len(sels) > 16 {
		return fmt.Errorf("remote_devices: at most 16: %w", ErrValidation)
	}
	seen := make(map[string]bool, len(sels))
	for i, s := range sels {
		if err := ValidateRemoteDeviceKind(s.Kind); err != nil {
			return fmt.Errorf("remote_devices[%d]: %w", i, err)
		}
		if seen[s.Kind] {
			return fmt.Errorf("remote_devices[%d]: kind %q asked for twice; at most one device per kind: %w", i, s.Kind, ErrValidation)
		}
		seen[s.Kind] = true
		n := 0
		for _, set := range []bool{s.UntilRevoked, s.TTL != 0, !s.ExpiresAt.IsZero()} {
			if set {
				n++
			}
		}
		if n > 1 {
			return fmt.Errorf("remote_devices[%d]: give at most one of until_revoked, ttl_sec and expires_at: %w", i, ErrValidation)
		}
		if s.TTL < 0 {
			return fmt.Errorf("remote_devices[%d]: ttl_sec must be positive: %w", i, ErrValidation)
		}
		if len(s.Owner) > 256 || len(s.Serial) > 256 {
			return fmt.Errorf("remote_devices[%d]: owner and serial are at most 256 characters: %w", i, ErrValidation)
		}
	}
	return nil
}

// RemoteDeviceEnvKey is the environment variable naming the endpoint of a
// leased device of kind (NEXUS_DEVICE_ADB for "adb").
func RemoteDeviceEnvKey(kind string) string {
	return RemoteDeviceEnvPrefix + strings.ToUpper(kind)
}

// Errors of remote device leasing. The HTTP layers map them to 404, 409 and
// 403.
var (
	ErrRemoteDeviceNotFound = errors.New("no matching connected remote device")
	ErrRemoteDeviceLeased   = errors.New("matching remote device is already leased")
)

// RemoteDeviceDeniedError is an authorization refusal of a lease.
type RemoteDeviceDeniedError struct{ Reason string }

func (e *RemoteDeviceDeniedError) Error() string {
	if e.Reason == "" {
		return "remote device use denied"
	}
	return "remote device use denied: " + e.Reason
}

// Is makes a denial match ErrForbidden.
func (e *RemoteDeviceDeniedError) Is(target error) bool { return target == ErrForbidden }

// RemoteDeviceAuthzRequest asks whether a principal may use a device.
type RemoteDeviceAuthzRequest struct {
	// Principal is the agent the lease is for; empty means the caller itself,
	// identified by CallerAuthorization.
	Principal string
	Kind      string
	Serial    string
	Owner     string
	// CallerAuthorization is the caller's Authorization header, used when
	// Principal is empty so the authorizer can check the caller itself.
	CallerAuthorization string
	// OwnerLend asks only whether Principal may be lent this device by its
	// owner for one lease (Hive's owner_lend check): the owner's consent is
	// proven by Nexus itself, and no standing grant is looked up or written.
	// Set it before the first check from who made the request; a denied
	// standing check is never retried with it.
	OwnerLend bool
	// SessionGrants, when not nil, makes this the check of a session-only
	// device: only this list counts, never a stored grant, and an empty one
	// denies everyone. It needs a Principal and excludes OwnerLend.
	SessionGrants *SessionDeviceGrants
}

// RemoteDeviceAuthzChecker decides whether a lease may be granted. A nil
// checker means the local trusted mode: every lease is allowed.
type RemoteDeviceAuthzChecker interface {
	CheckDeviceUse(ctx context.Context, req RemoteDeviceAuthzRequest) (allowed bool, reason string, err error)
}

// Actions of a RemoteDeviceShareEvent.
const (
	RemoteDeviceShared       = "shared"
	RemoteDeviceShareRevoked = "revoked"
)

// Scopes of a RemoteDeviceShareEvent.
const (
	// RemoteDeviceShareLease: the owner lent the device (a lease with LentBy).
	RemoteDeviceShareLease = "lease"
	// RemoteDeviceShareSession: the owner added the agent to the list of a
	// session-only device.
	RemoteDeviceShareSession = "session"
)

// RemoteDeviceShareEvent says that a device was shared with one agent, or taken
// back. It is a notice only and gives no access. It has no field for the
// device's label, serial or endpoint, which must not leave Nexus with it.
type RemoteDeviceShareEvent struct {
	Action    string
	Kind      string
	DeviceID  string
	Recipient string // the agent
	Sharer    string // the device's owner
	Scope     string
	// Version names this share of the device with Recipient. It is the same in
	// both events of a share and never comes back.
	Version string
	// ExpiresAt is when the access ends, nil = until it is revoked.
	ExpiresAt *time.Time
}

// RemoteDeviceShareNotifier passes share events on. An error that wraps
// ErrUnavailable may be tried again. A nil notifier means that nobody is told.
type RemoteDeviceShareNotifier interface {
	NotifyRemoteDeviceShare(ctx context.Context, ev RemoteDeviceShareEvent) error
}

// RemoteDeviceForward is the firewall opening for one lease: only SrcIP may
// reach DstIP:DstPort over TCP.
type RemoteDeviceForward struct {
	LeaseID string `json:"lease_id"`
	SrcIP   string `json:"src_ip"`
	DstIP   string `json:"dst_ip"`
	DstPort int    `json:"dst_port"`
}

// RemoteDeviceFirewall installs and removes per-lease forward rules.
type RemoteDeviceFirewall interface {
	AllowRemoteDeviceForward(ctx context.Context, f RemoteDeviceForward) error
	RevokeRemoteDeviceForward(ctx context.Context, f RemoteDeviceForward) error
}

// RemoteDeviceAttachRequest attaches devices to a VM or a job as it is
// created.
type RemoteDeviceAttachRequest struct {
	VMID  string
	JobID string
	// VMInstanceID and AttemptID pin the exact VM run or job attempt a lease
	// is for. A device another node owns is attached only to a complete
	// target (VMID with VMInstanceID, or JobID with AttemptID); an empty one
	// is never a wildcard.
	VMInstanceID string
	AttemptID    string
	Principal    string
	Selectors    []RemoteDeviceSelector
	// BindIP is the host address the per-lease listener binds (the VM's CNI
	// gateway); empty binds loopback.
	BindIP string
	// ClientIP is the only address allowed to connect (the VM's IP); empty
	// allows any address that can reach BindIP.
	ClientIP string
}

// RemoteDeviceManager grants and releases leases bound to VM and job
// lifecycles. Implementations keep all state in memory.
type RemoteDeviceManager interface {
	// Attach leases one device per selector, atomically: on error no lease is
	// held. It returns the env variables to inject.
	Attach(ctx context.Context, req RemoteDeviceAttachRequest) (map[string]string, error)
	// ReleaseVM and ReleaseJob end every lease held for the VM or job.
	ReleaseVM(ctx context.Context, vmID string)
	ReleaseJob(ctx context.Context, jobID string)
	// EnvForVM and EnvForJob return the env variables of the leases held now.
	EnvForVM(vmID string) map[string]string
	EnvForJob(jobID string) map[string]string
}

// RemoteDeviceRuntimeDir is where a VM sees its private read-only remote
// device runtime directory, and RemoteDeviceEndpointsFile the snapshot of
// its committed lease endpoints in it.
const (
	RemoteDeviceRuntimeDir    = "/run/nexus/remote-devices"
	RemoteDeviceEndpointsFile = "endpoints.json"
)

// VMRunInstanceID derives a live VM run instance ID from the VM's ID and the
// start time of its current run, so every start, restart or recreate changes
// it. It is empty without a start time.
func VMRunInstanceID(vmID string, startedAt time.Time) string {
	if vmID == "" || startedAt.IsZero() {
		return ""
	}
	return vmID + "@" + strconv.FormatInt(startedAt.UnixNano(), 36)
}

// RemoteDeviceEndpointRuntime keeps the per-VM remote device runtime
// directory: Prepare creates it with an empty endpoint snapshot for a new VM
// run before boot and returns its host path; Resume takes over a run that
// outlived a daemon restart, continuing its revisions; Remove deletes it
// when the run ends.
type RemoteDeviceEndpointRuntime interface {
	Prepare(vmID, instanceID string) (string, error)
	Resume(vmID, instanceID string) error
	Remove(vmID string)
}

// PreparedVMRun is a VM run being created on this node: the exact run a
// create-time attach from a device on another node binds to before boot.
type PreparedVMRun struct {
	VMID       string
	InstanceID string
	IP         string
	Gateway    string
	Owner      string
	// CallerSubject is the authenticated caller that created the VM, empty
	// when the create named no caller (auth disabled, loopback). A
	// create-time bridge for this run is bound only for that caller.
	CallerSubject string
}

// RemoteDeviceAttemptPreparer registers a job attempt being started on this
// node with its own isolated network namespace, so devices other nodes own
// can be bridged into that attempt only (never a shared host address). A
// prepared attempt is never visible to interactive hot-lend and carries
// traffic only once the device node committed the lease and activate was
// called (the attempt started). end tears the attempt's network and bridges
// down (failed store, cancel, completion); it is idempotent. Without
// per-attempt isolation PrepareJobAttempt fails, and the attach fails closed.
type RemoteDeviceAttemptPreparer interface {
	PrepareJobAttempt(ctx context.Context, jobID, attemptID, owner string) (activate func() bool, end func(reason string), err error)
}

// RemoteDeviceAttemptNetNS is implemented by a RemoteDeviceAttemptPreparer
// that gives each attempt its own network namespace: AttemptNetNS returns
// the namespace prepared attempt attemptID of jobID runs in ("" when none).
// The attempt's step containers join it, so only they reach its bridges.
type RemoteDeviceAttemptNetNS interface {
	AttemptNetNS(jobID, attemptID string) string
}

// RemoteDeviceRunPreparer registers VM runs being created, so devices other
// nodes own can be bridged to them before they boot. A prepared run is never
// visible to interactive hot-lend, and it only carries traffic once the
// device node committed the lease and ActivateVMRun was called.
type RemoteDeviceRunPreparer interface {
	// PrepareVMRun registers run for at most ttl; cancel drops it (and tears
	// down every bridge bound to it) at once.
	PrepareVMRun(run PreparedVMRun, ttl time.Duration) (cancel func(reason string), err error)
	// ActivateVMRun marks the prepared run as booted; false when it is not
	// (or no longer) prepared.
	ActivateVMRun(vmID, instanceID string) bool
}
