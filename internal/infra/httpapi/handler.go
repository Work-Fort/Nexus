// SPDX-License-Identifier: Apache-2.0

// Package httpapi implements the Nexus HTTP API with OpenAPI 3.1 documentation.
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/danielgtaylor/huma/v2/sse"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
)

const timeFormatJSON = "2006-01-02T15:04:05.000Z"

// --- huma input types ---

type CreateVMInput struct {
	Body struct {
		Owner            string              `json:"owner,omitempty" doc:"Explicit owner principal (defaults to authenticated caller)"`
		Name             string              `json:"name" doc:"VM name"`
		IdempotencyKey   string              `json:"idempotency_key,omitempty" doc:"Only on POST /v1/keyed/vms; refused here"`
		Tags             []string            `json:"tags,omitempty" doc:"VM tags (e.g. agent, dev)"`
		Labels           map[string]string   `json:"labels,omitempty" doc:"Free key=value labels, set at create: at most 32; keys are 1 to 63 characters of letters, digits, '.', '_', '/' and '-', values at most 256 characters. Carried on the VM's events and webhook events; no meaning to Nexus and no authorization signal"`
		ProjectID        string              `json:"project_id,omitempty" doc:"Opaque ID of the Hive project the VM belongs to; stands beside owner and does not replace it"`
		Endpoints        []domain.VMEndpoint `json:"endpoints,omitempty" doc:"Network endpoints the VM declares: name (unique, DNS label), port (1-65535, inside the VM), protocol (http, https, tcp, tls or udp; udp is reserved), roles (open lowercase strings such as metrics or ui; they grant nothing) and path (for the role metrics, default /metrics). A metrics endpoint of a running VM is listed by GET /v1/sd/prometheus and scraped through GET /v1/vms/{id}/endpoints/{name}/metrics. An endpoint with the role preview (http or https) of a running VM is reached, WebSockets included, through /v1/vms/{id}/endpoints/{name}/proxy/* by callers with vm:preview"`
		User             string              `json:"user,omitempty" doc:"Numeric UID:GID the container process runs as, e.g. 1000:1000, instead of the image's USER; both parts required, no names"`
		AdditionalGIDs   []uint32            `json:"additional_gids,omitempty" doc:"Supplementary numeric group IDs for the container process (e.g. for device access); at most 64, duplicates dropped"`
		AllowRoot        bool                `json:"allow_root,omitempty" doc:"Allow the container to run as uid 0 (no USER in the image, USER 0, or user 0:<gid>). Without it such a VM is refused with 403. Needs allow_root_reason, and allow_root in the caller's policy limits when a policy applies"`
		AllowRootReason  string              `json:"allow_root_reason,omitempty" doc:"Why the VM must run as root; required with allow_root, refused without it. Kept on the VM and written to the audit log"`
		Image            string              `json:"image,omitempty" doc:"OCI image"`
		Runtime          string              `json:"runtime,omitempty" doc:"Container runtime handler"`
		NetworkID        string              `json:"network_id,omitempty" doc:"Virtual network ID or name (empty = default bridge)"`
		DNS              *dnsConfigBody      `json:"dns,omitempty" doc:"DNS configuration"`
		RootSize         string              `json:"root_size,omitempty" doc:"Root filesystem size limit (e.g. 1G, 500M)"`
		Cores            int                 `json:"cores,omitempty" doc:"CPU core limit (cgroup quota)"`
		MemoryMiB        int                 `json:"memory_mib,omitempty" doc:"Memory limit in MiB (e.g. 768); give this or memory_gib"`
		MemoryGiB        int                 `json:"memory_gib,omitempty" doc:"Memory limit in whole GiB (stored as memory_gib x 1024 MiB); with memory_mib both must agree"`
		IdleTimeoutSec   int                 `json:"idle_timeout_sec,omitempty" doc:"Auto-reap VM after this many idle seconds (0 = policy default/disabled)"`
		MaxDurationSec   int                 `json:"max_duration_sec,omitempty" doc:"Auto-reap VM after this many total seconds (0 = policy default/disabled)"`
		StoppedTTLSec    int                 `json:"stopped_ttl_sec,omitempty" doc:"Delete the VM this many seconds after it stops (0 = policy/daemon default for reaped VMs, else kept)"`
		StopGraceSec     int                 `json:"stop_grace_sec,omitempty" doc:"Seconds the VM has to exit after its stop signal before it is killed (0 = 10, max 3600)"`
		RunsAs           string              `json:"runs_as,omitempty" doc:"Identity that runs inside the VM. It may not stop, change or delete the VM; another identity has to. Empty = not set"`
		RestartPolicy    string              `json:"restart_policy,omitempty" doc:"Restart policy (none, on-boot, always)" default:"none"`
		RestartStrategy  string              `json:"restart_strategy,omitempty" doc:"Restart strategy (immediate, backoff, fixed)" default:"backoff"`
		RestartMaxTries  int                 `json:"restart_max_tries,omitempty" doc:"Under restart policy always, give up after this many tries in a row to restart the VM (0 = never)"`
		HealthCheck      *domain.HealthCheck `json:"health_check,omitempty" doc:"Restart the VM when this check keeps failing"`
		Shell            string              `json:"shell,omitempty" doc:"Default shell for console sessions"`
		Init             bool                `json:"init,omitempty" doc:"Run the image's init system instead of its command; needs the vm:privileged permission unless the runtime is Kata"`
		NestedContainers bool                `json:"nested_containers,omitempty" doc:"Let the VM run containers of its own, e.g. with Podman. Needs a Kata runtime and the vm:nested-containers or vm:privileged permission"`
		Template         string              `json:"template,omitempty" doc:"Name or ID of the provisioning template. Turns on init, and needs what init needs. Without it, init picks the template for the image's distro"`
		Env              map[string]string   `json:"env,omitempty" doc:"Environment variables"`
		Shares           []string            `json:"shares,omitempty" doc:"Host shares from the daemon's configuration to attach: a share's name or, if the share allows it, <share>/<subpath>. A share is read-only unless the operator configured it with read_only: false; then the VM can write to the host directory. A restricted share needs the host-share:attach permission; any other share needs only vm:launch on the VM. Anyone with vm:exec on the VM can read and write what its shares expose"`
		Principal        string              `json:"principal,omitempty" doc:"Agent the VM is created for; the lessee of its remote device leases, sent to the authorizer"`
		RemoteDevices    []remoteDeviceSel   `json:"remote_devices,omitempty" doc:"Remote devices (bridged from client machines) to lease to the VM; each endpoint is injected as NEXUS_DEVICE_<KIND>. Distinct from host devices"`
		SecretFiles      []secretFileBody    `json:"secret_files,omitempty" maxItems:"16" doc:"Files for the VM's first run, each at /run/nexus/secrets/<name> in a read-only tmpfs owned by root. Held in the daemon's memory only: never stored, and never returned (responses show secrets, without content). An explicit stop or delete wipes them"`
		SecretFilesOn    string              `json:"secret_files_on_restart,omitempty" enum:"drop,keep" doc:"What a restart by the restart policy or health check does with the secret files: drop (default) starts the VM without them, labelled nexus.secrets=missing; keep reuses the daemon's in-memory copy while the daemon runs"`
		DeviceClasses    []string            `json:"device_classes,omitempty" doc:"Host hardware classes the VM claims at each start: gpu, npu or rdma (duplicates dropped). Needs a bounded memory limit; not under Kata. The policy-only class device and unknown classes are refused with 400"`
		ExecToken        bool                `json:"exec_token,omitempty" doc:"Also mint an exec token for the VM, returned once with the first answer. Only on POST /v1/keyed/vms; refused here"`
		ExecTokenTTLSec  *int32              `json:"exec_token_ttl_sec,omitempty" doc:"Lifetime of the exec token from now, more than 0; needs exec_token"`
	}
}

// secretFileBody is a secret file of a create or start request.
type secretFileBody struct {
	Name       string `json:"name" pattern:"^[A-Za-z0-9._-]{1,64}$" doc:"File name under /run/nexus/secrets; not . or .."`
	ContentB64 string `json:"content_b64" doc:"Content, base64 (standard encoding); at most 64 KiB decoded, 256 KiB for all files"`
	Mode       uint32 `json:"mode,omitempty" maximum:"511" doc:"Permission bits as a number, e.g. 256 for 0400 (the default when omitted or 0)"`
	UID        uint32 `json:"uid,omitempty" doc:"Owner (numeric) inside the VM; default 0"`
	GID        uint32 `json:"gid,omitempty" doc:"Group (numeric) inside the VM; default 0"`
}

// toSecretFiles decodes the secret files of a request.
func toSecretFiles(in []secretFileBody) ([]domain.SecretFile, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]domain.SecretFile, len(in))
	for i, f := range in {
		content, err := base64.StdEncoding.DecodeString(f.ContentB64)
		if err != nil {
			domain.WipeSecretFiles(out[:i])
			return nil, fmt.Errorf("secret_files[%d].content_b64 is not valid base64: %w", i, domain.ErrValidation)
		}
		out[i] = domain.SecretFile{Name: f.Name, Content: content, Mode: f.Mode, UID: f.UID, GID: f.GID}
	}
	return out, nil
}

// startVMBody is the optional body of a start request. Clients send none,
// or JSON null.
type startVMBody struct {
	_             struct{}         `nullable:"true"`
	SecretFiles   []secretFileBody `json:"secret_files,omitempty" maxItems:"16" doc:"Replaces the VM's secret files for this run (an empty list: none). Omitted: the files given at create, or kept for a restart, if any; else none"`
	SecretFilesOn string           `json:"secret_files_on_restart,omitempty" enum:"drop,keep" doc:"What restarts by the restart policy or health check do with the secret files from now on: drop or keep"`
}

type StartVMInput struct {
	ID string `path:"id" doc:"VM ID or name"`
	// A pointer makes the body optional.
	Body *startVMBody
}

// startOptions returns the options of a start request's body.
func startOptions(body *startVMBody) (app.StartVMOptions, error) {
	if body == nil {
		return app.StartVMOptions{}, nil
	}
	files, err := toSecretFiles(body.SecretFiles)
	if err != nil {
		return app.StartVMOptions{}, err
	}
	return app.StartVMOptions{
		ReplaceSecrets:       body.SecretFiles != nil,
		SecretFiles:          files,
		SecretFilesOnRestart: domain.SecretsOnRestart(body.SecretFilesOn),
	}, nil
}

type remoteDeviceSel struct {
	Kind   string `json:"kind" doc:"Device kind, e.g. adb"`
	Owner  string `json:"owner,omitempty" doc:"Owner (the subject that connected the device); empty matches any"`
	Serial string `json:"serial,omitempty" doc:"Device serial; empty takes any free device of the kind and owner"`
	// At most one of the three; none keeps the lease bound to the VM run.
	UntilRevoked bool       `json:"until_revoked,omitempty" doc:"Lease without a deadline; it still ends with the VM run, on revoke or tunnel disconnect"`
	TTLSec       int32      `json:"ttl_sec,omitempty" doc:"Lease duration in seconds from creation"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty" doc:"Absolute lease deadline (RFC 3339)"`
}

func toRemoteDeviceSelectors(in []remoteDeviceSel) []domain.RemoteDeviceSelector {
	if len(in) == 0 {
		return nil
	}
	out := make([]domain.RemoteDeviceSelector, len(in))
	for i, s := range in {
		out[i] = domain.RemoteDeviceSelector{Kind: s.Kind, Owner: s.Owner, Serial: s.Serial, UntilRevoked: s.UntilRevoked,
			TTL: time.Duration(s.TTLSec) * time.Second}
		if s.ExpiresAt != nil {
			out[i].ExpiresAt = *s.ExpiresAt
		}
	}
	return out
}

type ListVMsInput struct {
	Hardware bool     `query:"hardware" doc:"List only VMs that hold hardware: declared device_classes or attached host devices"`
	NodeID   string   `query:"node_id" doc:"Filter by owning cluster node id"`
	Tag      []string `query:"tag" doc:"Filter by tag (AND by default)"`
	TagMatch string   `query:"tag_match" doc:"Tag match mode: all (default) or any"`
}

type UpdateTagsInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Tags []string `json:"tags" doc:"New tags for the VM"`
	}
}

type VMPathInput struct {
	ID string `path:"id" doc:"VM ID or name"`
}

// vmHoldBody is a VM's hold in responses, shaped as Proto's nexus.v1.VmHold.
type vmHoldBody struct {
	Held       bool   `json:"held,omitempty" doc:"The VM is held: nothing starts or resumes it until the hold is released"`
	Generation uint32 `json:"generation,omitempty" doc:"Nexus's per-VM hold generation: incremented by each new hold; a release must name it"`
	HoldID     string `json:"hold_id,omitempty" doc:"The caller's opaque id of the hold"`
	Reason     string `json:"reason,omitempty" doc:"Why the VM is held"`
	Principal  string `json:"principal,omitempty" doc:"The principal that set the hold"`
}

// HoldBody is a hold's optional caller-supplied identity.
type HoldBody struct {
	HoldID string `json:"hold_id,omitempty" maxLength:"256" doc:"Opaque caller id of the hold (for example the caller's own generation)"`
	Reason string `json:"reason,omitempty" maxLength:"1024" doc:"Why the VM is held"`
}

func (b *HoldBody) opts() app.HoldOptions {
	if b == nil {
		return app.HoldOptions{}
	}
	return app.HoldOptions{ID: b.HoldID, Reason: b.Reason}
}

type HoldVMInput struct {
	ID   string    `path:"id" doc:"VM ID or name"`
	Body *HoldBody `required:"false"`
}

// ReleaseBody names the hold to release; the query parameters do the same.
type ReleaseBody struct {
	Generation int64 `json:"generation,omitempty" doc:"The VM's current hold_generation"`
	Force      bool  `json:"force,omitempty" doc:"Release whatever the generation (logged)"`
	Resume     bool  `json:"resume,omitempty" doc:"Thaw a paused VM, continuing the interrupted command, instead of stopping it"`
}

type ReleaseVMInput struct {
	ID         string       `path:"id" doc:"VM ID or name"`
	Generation int64        `query:"generation" doc:"The VM's current hold_generation"`
	Force      bool         `query:"force" doc:"Release whatever the generation (logged)"`
	Resume     bool         `query:"resume" doc:"Thaw a paused VM instead of stopping it"`
	Body       *ReleaseBody `required:"false"`
}

type PatchVMInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		RootSize     string  `json:"root_size,omitempty" doc:"New root size (must be larger than current)"`
		Shell        *string `json:"shell,omitempty" doc:"Default shell for console sessions"`
		StopGraceSec *int    `json:"stop_grace_sec,omitempty" doc:"Seconds the VM has to exit after its stop signal before it is killed (0 = 10, max 3600)"`
		RunsAs       *string `json:"runs_as,omitempty" doc:"Identity that runs inside the VM, which may then not stop, change or delete it; empty clears it. Applies at once, also to a running VM. That identity can't change it"`
		// A pointer tells "not given" from an empty list (clear).
		DeviceClasses *[]string `json:"device_classes,omitempty" doc:"Replace the hardware classes the VM claims (gpu, npu, rdma; an empty list clears them). The VM must be stopped (409 otherwise); its container is recreated"`
	}
}

type StopVMInput struct {
	ID string `path:"id" doc:"VM ID or name"`
	// A pointer makes the body optional.
	Body *struct {
		GraceSec *int `json:"grace_sec,omitempty" doc:"Seconds to wait before killing the VM, for this stop only (1-3600); omitted = the VM's stop_grace_sec"`
		Async    bool `json:"async,omitempty" doc:"Return 202 once the stop signal was sent and finish in the background; the VM then stays stopped until it is started explicitly"`
		Force    bool `json:"force,omitempty" doc:"Kill the VM at once, without its stop signal or grace period; cuts short a stop in progress. Can't be combined with grace_sec"`
	}
}

type StopVMOutput struct {
	Status int
}

type ExecVMInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Cmd []string `json:"cmd" doc:"Command to execute"`
	}
}

type CreateDriveInput struct {
	Body struct {
		Owner          string   `json:"owner,omitempty" doc:"Owning principal identity"`
		Name           string   `json:"name" doc:"Drive name"`
		IdempotencyKey string   `json:"idempotency_key,omitempty" doc:"Only on POST /v1/keyed/drives; refused here"`
		Size           string   `json:"size" doc:"Size (e.g. 1G, 500Mi)"`
		MountPath      string   `json:"mount_path" doc:"Mount path inside VM"`
		Tags           []string `json:"tags,omitempty" doc:"Drive tags; with the owner they decide which vm_scope covers the drive"`
	}
}

// CloneDriveInput is the CSI-shaped request body for POST /v1/drives/clone.
// Field names mirror k8s PVC dataSource:
//
//	source_volume_ref  -> the existing drive (name or ID) to clone from.
//	name               -> the new drive's name.
//	mount_path         -> optional CSI mount target. When omitted the
//	                     clone inherits the source drive's mount_path
//	                     (CSI separates volume creation from mount-
//	                     target declaration; mount_path is a property
//	                     of the consuming runtime, not the volume).
//	snapshot_name      -> optional named intermediate VolumeSnapshot.
//	                     Omitted = ephemeral, deleted after clone.
type CloneDriveInput struct {
	Body struct {
		SourceVolumeRef string   `json:"source_volume_ref" doc:"Source drive ID or name to clone from"`
		Name            string   `json:"name" doc:"New drive name"`
		MountPath       string   `json:"mount_path,omitempty" doc:"Optional mount path; inherits from source when omitted"`
		SnapshotName    string   `json:"snapshot_name,omitempty" doc:"Optional intermediate snapshot name; if set, the snapshot is retained"`
		AllowLive       bool     `json:"allow_live,omitempty" doc:"Clone a source attached read-write to a running VM (crash-consistent only)"`
		AllowFullCopy   bool     `json:"allow_full_copy,omitempty" doc:"When the source has snapshots, copy all of its data into the new drive instead of failing with 409 (default false: copy-on-write only)"`
		Tags            []string `json:"tags,omitempty" doc:"The new drive's tags; the source's tags are not copied"`
	}
}

type DrivePathInput struct {
	ID string `path:"id" doc:"Drive ID or name"`
}

type DetachDriveInput struct {
	ID   string `path:"id" doc:"Drive ID or name"`
	VMID string `query:"vm_id" doc:"VM ID or name to detach from; required when the drive is attached to several VMs"`
}

type AttachDriveInput struct {
	ID   string `path:"id" doc:"Drive ID or name"`
	Body struct {
		VMID     string `json:"vm_id" doc:"VM ID to attach to"`
		ReadOnly bool   `json:"read_only,omitempty" doc:"Mount read-only for this attachment"`
	}
}

type DriveOwnerInput struct {
	ID   string `path:"id" doc:"Drive ID or name"`
	Body struct {
		Owner string   `json:"owner" doc:"New owning principal identity"`
		Tags  []string `json:"tags,omitempty" doc:"New drive tags; replaces the current ones"`
	}
}

type ResizeDriveInput struct {
	ID   string `path:"id" doc:"Drive ID or name"`
	Body struct {
		Size string `json:"size" doc:"New drive size (e.g. 20G, 512M)"`
	}
}

type DrivePinHotInput struct {
	ID   string `path:"id" doc:"Drive ID or name"`
	Body struct {
		PinHot bool `json:"pin_hot" doc:"Keep the drive on the hot tier"`
	}
}

type CreateDeviceInput struct {
	Body struct {
		Name          string `json:"name" doc:"Device name"`
		HostPath      string `json:"host_path" doc:"Device path on host"`
		ContainerPath string `json:"container_path" doc:"Device path in container"`
		Permissions   string `json:"permissions" doc:"Permissions (r, w, m combination)"`
		GID           uint32 `json:"gid,omitempty" doc:"Device group ID"`
		Shared        bool   `json:"shared,omitempty" doc:"The mapping may be attached to several VMs at once (e.g. GPU render nodes, RDMA uverbs); default exclusive"`
	}
}

type DevicePathInput struct {
	ID string `path:"id" doc:"Device ID or name"`
}

type AttachDeviceInput struct {
	ID   string `path:"id" doc:"Device ID or name"`
	Body struct {
		VMID string `json:"vm_id" doc:"VM ID to attach to"`
	}
}

type UpdateEnvInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Env map[string]string `json:"env" doc:"Complete environment; keys not listed are removed"`
	}
}

type PatchEnvInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Set   map[string]string `json:"set,omitempty" doc:"Variables to add or overwrite; other keys are kept"`
		Unset []string          `json:"unset,omitempty" doc:"Variable names to remove"`
	}
}

type UpdateSharesInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Shares []string `json:"shares" doc:"All host shares of the VM, as <share> or <share>/<subpath>; others are detached, except auto_attach shares. A share is read-only unless the operator configured it with read_only: false; adding a restricted share needs the host-share:attach permission"`
	}
}

// HostShareListOutput is the response of GET /v1/host-shares.
type HostShareListOutput struct {
	Body []domain.HostShareOffer
}

type PatchSharesInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Add    []string `json:"add,omitempty" doc:"Host shares to attach, as <share> or <share>/<subpath>; other shares are kept. A share is read-only unless the operator configured it with read_only: false; a restricted share needs the host-share:attach permission"`
		Remove []string `json:"remove,omitempty" doc:"Host shares to detach, spelled as the VM lists them"`
	}
}

type UpdateImageInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Image           string `json:"image" doc:"New OCI image reference"`
		AllowRoot       *bool  `json:"allow_root,omitempty" doc:"Change the VM's allow_root opt-in with the image: true lets the container run as root (needs allow_root_reason and the allow_root policy limit), false clears it and its reason; omitted keeps both"`
		AllowRootReason string `json:"allow_root_reason,omitempty" doc:"Why the VM must run as root; required with allow_root: true and refused otherwise"`
	}
}

type UpdateResourcesInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Cores     *int `json:"cores,omitempty" doc:"CPU core limit (0 = no limit; omitted = unchanged)"`
		MemoryMiB *int `json:"memory_mib,omitempty" doc:"Memory limit in MiB (0 = no limit; omitted = unchanged)"`
		MemoryGiB *int `json:"memory_gib,omitempty" doc:"Memory limit in whole GiB (0 = no limit; omitted = unchanged); with memory_mib both must agree"`
	}
}

// SetVMOwnerInput is workfort.nexus.v1.SetVmOwnerRequest.
type SetVMOwnerInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		Owner         string  `json:"owner" doc:"The new owner: one concrete principal"`
		ExpectedOwner *string `json:"expected_owner" required:"false" doc:"The owner the VM has now; \"\" for a VM without one. Required: omitted or null is refused with 400, a stale value with 409"`
	}
}

type UpdateRestartPolicyInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		RestartPolicy   string `json:"restart_policy" doc:"Restart policy (none, on-boot, always)"`
		RestartStrategy string `json:"restart_strategy" doc:"Restart strategy (immediate, backoff, fixed)"`
		RestartMaxTries *int   `json:"restart_max_tries,omitempty" doc:"Under policy always, give up after this many tries in a row (0 = never); setting it also forgets the tries so far. Omitted = unchanged"`
	}
}

type UpdateHealthCheckInput struct {
	ID   string `path:"id" doc:"VM ID or name"`
	Body struct {
		domain.HealthCheck
		Disabled bool `json:"disabled,omitempty" doc:"Remove the health check; leave out everything else"`
	}
}

type CreateTemplateInput struct {
	Body struct {
		Name   string `json:"name" doc:"Template name"`
		Distro string `json:"distro" doc:"Target distro (matches /etc/os-release ID)"`
		Script string `json:"script" doc:"Provisioning script content"`
	}
}

type TemplatePathInput struct {
	ID string `path:"ref" doc:"Template ID or name"`
}

type UpdateTemplateInput struct {
	ID   string `path:"ref" doc:"Template ID or name"`
	Body struct {
		Name   string `json:"name,omitempty" doc:"Template name"`
		Distro string `json:"distro,omitempty" doc:"Target distro"`
		Script string `json:"script,omitempty" doc:"Provisioning script content"`
	}
}

// --- huma output types ---

type VMOutput struct {
	Body vmResponse
}

type VMListOutput struct {
	Body []vmResponse
}

type ExecOutput struct {
	Body execResponse
}

type DriveOutput struct {
	Body driveResponse
}

type DriveListOutput struct {
	Body []driveResponse
}

type DeviceOutput struct {
	Body deviceResponse
}

type DeviceListOutput struct {
	Body []deviceResponse
}

type TemplateOutput struct {
	Body templateResponse
}

type TemplateListOutput struct {
	Body []templateResponse
}

type StatusOutput struct {
	Body statusBody
}

type PrometheusTargetsOutput struct {
	Body []prometheusTarget
}

// --- response body types ---

type prometheusTarget struct {
	Targets []string          `json:"targets" doc:"List of host:port targets"`
	Labels  map[string]string `json:"labels" doc:"Label set for this target group"`
}

type dnsConfigBody struct {
	Servers []string `json:"servers,omitempty" doc:"DNS nameservers"`
	Search  []string `json:"search,omitempty" doc:"DNS search domains"`
}

type statusBody struct {
	Status string `json:"status" doc:"Operation status"`
}

type healthResponse struct {
	State         string  `json:"state,omitempty" doc:"starting, healthy, unhealthy, or error if the check could not be carried out; absent unless the VM is running"`
	Restarts      int     `json:"restarts" doc:"Health restarts since the VM last recovered or was started explicitly"`
	GaveUp        bool    `json:"gave_up" doc:"The VM is still unhealthy after max_restarts restarts and is no longer restarted"`
	LastFailure   string  `json:"last_failure,omitempty" doc:"Why the last failed check failed"`
	LastFailureAt *string `json:"last_failure_at,omitempty" doc:"When the last failed check ended"`
	LastError     string  `json:"last_error,omitempty" doc:"Why the check could not be carried out, in state error"`
}

type vmResponse struct {
	ID               string              `json:"id" doc:"VM ID"`
	NodeID           string              `json:"node_id,omitempty" doc:"Owning cluster node ID"`
	Owner            string              `json:"owner,omitempty" doc:"Owning principal identity"`
	Name             string              `json:"name" doc:"VM name"`
	Tags             []string            `json:"tags" doc:"VM tags"`
	State            string              `json:"state" doc:"Current state"`
	Image            string              `json:"image" doc:"OCI image"`
	Runtime          string              `json:"runtime" doc:"Runtime handler"`
	IP               string              `json:"ip,omitempty" doc:"Assigned IP address"`
	Gateway          string              `json:"gateway,omitempty" doc:"Network gateway"`
	NetworkID        string              `json:"network_id,omitempty" doc:"Virtual network ID"`
	DNS              *dnsConfigBody      `json:"dns,omitempty" doc:"DNS configuration"`
	RootSize         *string             `json:"root_size,omitempty" doc:"Root filesystem size limit"`
	Cores            int                 `json:"cores,omitempty" doc:"CPU core limit"`
	MemoryMiB        int                 `json:"memory_mib,omitempty" doc:"Memory limit in MiB"`
	MemoryGiB        int                 `json:"memory_gib,omitempty" doc:"Memory limit in GiB, rounded up from memory_mib (for older readers)"`
	IdleTimeoutSec   int                 `json:"idle_timeout_sec,omitempty" doc:"Idle timeout before reaping in seconds"`
	MaxDurationSec   int                 `json:"max_duration_sec,omitempty" doc:"Maximum runtime duration before reaping in seconds"`
	StoppedTTLSec    int                 `json:"stopped_ttl_sec,omitempty" doc:"Seconds a stopped VM is kept before it is deleted"`
	StopGraceSec     int                 `json:"stop_grace_sec,omitempty" doc:"Seconds the VM has to exit after its stop signal (absent = 10)"`
	RunsAs           string              `json:"runs_as,omitempty" doc:"Identity that runs inside the VM, which may not stop, change or delete it"`
	Draining         bool                `json:"draining" doc:"The VM was told to stop and has not exited yet; state stays running until it has"`
	DrainDeadline    *string             `json:"drain_deadline,omitempty" doc:"When a draining VM is killed"`
	StopHold         bool                `json:"stop_hold" doc:"The VM was stopped explicitly and stays stopped, whatever its restart policy, until it is started explicitly"`
	Held             bool                `json:"held" doc:"The VM is held (hold or interrupt): nothing starts or resumes it until the hold is released"`
	HoldGeneration   int64               `json:"hold_generation" doc:"The VM's hold generation: incremented by each new hold; a release must name it"`
	HoldID           string              `json:"hold_id,omitempty" doc:"The caller's opaque id of the current hold"`
	HoldReason       string              `json:"hold_reason,omitempty" doc:"Why the VM is held"`
	HeldBy           string              `json:"held_by,omitempty" doc:"The principal that set the current hold"`
	Hold             *vmHoldBody         `json:"hold,omitempty" doc:"The VM's hold (Proto VmHold), when it has ever been held: held false with a generation means the last hold was released"`
	Paused           bool                `json:"paused" doc:"The VM is frozen (state paused); its memory and processes are kept"`
	LastExitCode     *int                `json:"last_exit_code,omitempty" doc:"Exit code of the main process's last exit"`
	ExitReason       string              `json:"exit_reason,omitempty" doc:"Why the VM last stopped: exited, crashed, oom_killed, runtime_lost or stopped"`
	ExitDetail       string              `json:"exit_detail,omitempty" doc:"Diagnostic detail on exit_reason, when there is any"`
	RestartPolicy    string              `json:"restart_policy" doc:"Restart policy"`
	RestartStrategy  string              `json:"restart_strategy" doc:"Restart strategy"`
	RestartMaxTries  int                 `json:"restart_max_tries,omitempty" doc:"Tries in a row to restart the VM after its main process exited before giving up; absent = no limit"`
	RestartTries     int                 `json:"restart_tries,omitempty" doc:"Tries so far; only counted with restart_max_tries"`
	RestartGaveUp    bool                `json:"restart_gave_up,omitempty" doc:"restart_max_tries was reached; the VM stays stopped until it is started explicitly"`
	HealthCheck      *domain.HealthCheck `json:"health_check,omitempty" doc:"Health check, with defaults filled in"`
	Health           *healthResponse     `json:"health,omitempty" doc:"Result of the health check; absent without one"`
	Shell            string              `json:"shell,omitempty" doc:"Default shell for console sessions"`
	Init             bool                `json:"init" doc:"Whether init injection is enabled"`
	NestedContainers bool                `json:"nested_containers" doc:"Whether the VM may run containers of its own"`
	Env              map[string]string   `json:"env,omitempty" doc:"Environment variables; absent when the caller may not read them"`
	Secrets          []domain.SecretInfo `json:"secrets" doc:"The secret files of the VM's current or next run, at /run/nexus/secrets/<name>: name, mode, uid and gid, never the content"`
	Labels           map[string]string   `json:"labels,omitempty" doc:"The VM's labels, set at create, plus the labels Nexus sets, which replace a VM label of the same key: nexus.secrets=missing when the VM was given secret files it no longer has (after a daemon restart, or a restart that dropped them). Not an authorization signal"`
	ProjectID        string              `json:"project_id,omitempty" doc:"Opaque ID of the Hive project the VM belongs to"`
	Endpoints        []domain.VMEndpoint `json:"endpoints,omitempty" doc:"Network endpoints the VM declares"`
	Shares           []string            `json:"shares,omitempty" doc:"Host shares attached: <share> or <share>/<subpath>. Each is read-only unless the share is configured with read_only: false, in which case the VM can write to the host directory; share_mounts says which"`
	ShareMounts      []domain.ShareMount `json:"share_mounts,omitempty" doc:"How each attached host share is mounted: the entry from shares, its path in the container, and whether the VM can write to it (writable) or only read it. The host path is never shown. Entries whose share this node no longer configures are left out"`
	User             string              `json:"user,omitempty" doc:"Numeric UID:GID the container process runs as; absent = the image's USER"`
	AdditionalGIDs   []uint32            `json:"additional_gids,omitempty" doc:"Supplementary numeric group IDs of the container process"`
	AllowRoot        bool                `json:"allow_root,omitempty" doc:"The VM was allowed to run as uid 0"`
	AllowRootReason  string              `json:"allow_root_reason,omitempty" doc:"Why the VM was allowed to run as root"`
	TemplateID       string              `json:"template_id,omitempty" doc:"Provisioning template ID"`
	ScriptOverride   string              `json:"script_override,omitempty" doc:"Per-VM script override"`
	CreatedAt        string              `json:"created_at" doc:"Creation timestamp"`
	StartedAt        *string             `json:"started_at,omitempty" doc:"Start timestamp"`
	StoppedAt        *string             `json:"stopped_at,omitempty" doc:"Stop timestamp"`
	Hardware         *vmHardwareJSON     `json:"hardware,omitempty" doc:"Hardware the VM claims and holds; absent when it holds none. Never shows raw host paths"`
}

// vmHardwareJSON is a VM's hardware, shaped as Proto's nexus.v1.VmHardware
// (host_path is left unset).
type vmHardwareJSON struct {
	DeviceClasses []string               `json:"device_classes" doc:"Declared device classes: gpu, npu or rdma"`
	Resolved      []vmResolvedDeviceJSON `json:"resolved,omitempty" doc:"Devices the classes resolved to; only while the VM is running"`
	Devices       []vmHardwareDeviceJSON `json:"devices,omitempty" doc:"Host device mappings attached explicitly"`
}

type vmResolvedDeviceJSON struct {
	Class  string `json:"class" doc:"Device class"`
	Shared bool   `json:"shared" doc:"The device may be used by other VMs and jobs at the same time"`
}

type vmHardwareDeviceJSON struct {
	ID     string `json:"id" doc:"Device mapping ID"`
	Name   string `json:"name" doc:"Device mapping name"`
	Class  string `json:"class" doc:"Hardware class: gpu, npu, rdma or device"`
	Shared bool   `json:"shared" doc:"The mapping may be attached to several VMs at once"`
}

// hardwareToJSON renders a VM's hardware for the API (nil: none).
func hardwareToJSON(hw *domain.VMHardware) *vmHardwareJSON {
	if hw == nil {
		return nil
	}
	out := &vmHardwareJSON{DeviceClasses: make([]string, len(hw.DeviceClasses))}
	for i, c := range hw.DeviceClasses {
		out.DeviceClasses[i] = string(c)
	}
	for _, r := range hw.Resolved {
		out.Resolved = append(out.Resolved, vmResolvedDeviceJSON{Class: string(r.Class), Shared: r.Shared})
	}
	for _, d := range hw.Devices {
		out.Devices = append(out.Devices, vmHardwareDeviceJSON{ID: d.ID, Name: d.Name, Class: string(d.Class), Shared: d.Shared})
	}
	return out
}

type driveResponse struct {
	ID        string   `json:"id" doc:"Drive ID"`
	NodeID    string   `json:"node_id,omitempty" doc:"Owning cluster node ID"`
	Owner     string   `json:"owner,omitempty" doc:"Owning principal identity; empty means only an operator may use the drive"`
	Tags      []string `json:"tags,omitempty" doc:"Drive tags"`
	Name      string   `json:"name" doc:"Drive name"`
	SizeBytes uint64   `json:"size_bytes" doc:"Size in bytes"`
	MountPath string   `json:"mount_path" doc:"Mount path"`
	VMID      *string  `json:"vm_id,omitempty" doc:"Attached VM ID, set only when the drive has exactly one attachment"`
	ReadOnly  bool     `json:"read_only,omitempty" doc:"The only attachment is read-only, set only when the drive has exactly one attachment"`

	Attachments []driveAttachmentResponse `json:"attachments" doc:"Every VM the drive is attached to: any number read-only plus at most one writable"`
	CreatedAt   string                    `json:"created_at" doc:"Creation timestamp"`

	Tier          string     `json:"tier" doc:"Storage tier: hot, cold, migrating_to_cold or migrating_to_hot"`
	PinHot        bool       `json:"pin_hot" doc:"The drive is kept on the hot tier: idle tiering never moves it"`
	TierUpdatedAt *time.Time `json:"tier_updated_at,omitempty" doc:"When the tier last changed"`

	CredentialProtected bool   `json:"credential_protected,omitempty" doc:"The drive holds or held a credential: it never leaves this node and mounts read-only in one VM"`
	CredentialVMID      string `json:"credential_vm_id,omitempty" doc:"The one VM a protected drive may be attached to"`

	SnapshotCount      int    `json:"snapshot_count" doc:"Live drive snapshots of this drive"`
	SnapshotSpaceBytes uint64 `json:"snapshot_space_bytes" doc:"How much the drive's snapshots may hold beyond its size: the largest of the matching schedules', else the drive's own setting, else its size"`
	SnapshotSpaceFull  bool   `json:"snapshot_space_full,omitempty" doc:"The snapshot space is full: writes to the drive fail until an admin raises it or deletes snapshots"`
}

type driveAttachmentResponse struct {
	VMID     string `json:"vm_id" doc:"Attached VM ID"`
	ReadOnly bool   `json:"read_only" doc:"Mounted read-only in this VM"`
}

// cloneDriveResponse extends driveResponse with the CSI provenance
// fields the immediate caller may want to record. Provenance is
// REQUEST-SCOPED ONLY — it is not persisted on domain.Drive, so a
// later GET /v1/drives/{id} returns the standard driveResponse shape
// without these fields.
type cloneDriveResponse struct {
	ID              string  `json:"id" doc:"Drive ID"`
	Name            string  `json:"name" doc:"Drive name"`
	SizeBytes       uint64  `json:"size_bytes" doc:"Size in bytes (inherited from source)"`
	MountPath       string  `json:"mount_path" doc:"Mount path (inherited from source unless overridden)"`
	VMID            *string `json:"vm_id,omitempty" doc:"Attached VM ID (always nil for fresh clones)"`
	CreatedAt       string  `json:"created_at" doc:"Creation timestamp"`
	SourceVolumeRef string  `json:"source_volume_ref" doc:"Source drive that was cloned (request-scoped echo, not persisted)"`
	SnapshotName    string  `json:"snapshot_name,omitempty" doc:"Retained intermediate snapshot name, if any"`
}

type CloneDriveOutput struct {
	Body cloneDriveResponse
}

type deviceResponse struct {
	ID            string  `json:"id" doc:"Device ID"`
	Name          string  `json:"name" doc:"Device name"`
	HostPath      string  `json:"host_path" doc:"Host device path"`
	ContainerPath string  `json:"container_path" doc:"Container device path"`
	Permissions   string  `json:"permissions" doc:"Device permissions"`
	GID           uint32  `json:"gid" doc:"Device group ID"`
	VMID          *string `json:"vm_id,omitempty" doc:"Attached VM ID: the first attachment; a shared mapping may be attached to more VMs"`
	Class         string  `json:"class,omitempty" doc:"Hardware class derived from the real host device: gpu, npu, rdma or device"`
	Shared        bool    `json:"shared" doc:"The mapping may be attached to several VMs at once"`
	CreatedAt     string  `json:"created_at" doc:"Creation timestamp"`
}

type templateResponse struct {
	ID        string `json:"id" doc:"Template ID"`
	Name      string `json:"name" doc:"Template name"`
	Distro    string `json:"distro" doc:"Target distro"`
	Script    string `json:"script" doc:"Provisioning script"`
	CreatedAt string `json:"created_at" doc:"Creation timestamp"`
	UpdatedAt string `json:"updated_at" doc:"Last update timestamp"`
}

type execResponse struct {
	ExitCode int    `json:"exit_code" doc:"Process exit code"`
	Stdout   string `json:"stdout" doc:"Standard output"`
	Stderr   string `json:"stderr" doc:"Standard error"`
}

// --- SSE exec stream types ---

type stdoutData struct {
	Data string `json:"data"`
}
type stderrData struct {
	Data string `json:"data"`
}
type exitData struct {
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty" doc:"Why the command could not be run; exit_code is then -1"`
}

// sseWriter adapts an SSE sender into an io.Writer. Each Write call sends one
// SSE event whose type is determined by the makeMsg function.
type sseWriter struct {
	send    sse.Sender
	makeMsg func(string) sse.Message
	mu      *sync.Mutex
}

func (w *sseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.send(w.makeMsg(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// --- helpers ---

// vmToResponse renders vm for the API. svc, when non-nil, resolves the VM's
// share_mounts from the daemon's host share configuration.
func vmToResponse(svc *app.VMService, vm *domain.VM) vmResponse {
	tags := vm.Tags
	if tags == nil {
		tags = []string{}
	}
	r := vmResponse{
		ID:             vm.ID,
		NodeID:         vm.NodeID,
		Owner:          vm.Owner,
		Name:           vm.Name,
		Tags:           tags,
		State:          string(vm.State),
		Image:          vm.Image,
		Runtime:        vm.Runtime,
		IP:             vm.IP,
		Gateway:        vm.Gateway,
		NetworkID:      vm.NetworkID,
		Cores:          vm.Cores,
		MemoryMiB:      vm.MemoryMiB,
		MemoryGiB:      domain.MiBToGiBCeil(vm.MemoryMiB),
		IdleTimeoutSec: vm.IdleTimeoutSec,
		MaxDurationSec: vm.MaxDurationSec,
		StoppedTTLSec:  vm.StoppedTTLSec,
		StopGraceSec:   vm.StopGraceSec,
		RunsAs:         vm.RunsAs,
		Draining:       vm.Draining(),
		StopHold:       vm.StopHold,
		Held:           vm.Held,
		HoldGeneration: vm.HoldGeneration,
		HoldID:         vm.HoldID,
		HoldReason:     vm.HoldReason,
		HeldBy:         vm.HeldBy,
		LastExitCode:   vm.LastExitCode,
		ExitReason:     vm.ExitReason,
		ExitDetail:     vm.ExitDetail,
		CreatedAt:      vm.CreatedAt.UTC().Format(timeFormatJSON),
	}
	if vm.Paused && vm.State == domain.VMStateRunning {
		r.State = string(domain.VMStatePaused)
		r.Paused = true
	}
	if vm.Held || vm.HoldGeneration > 0 {
		r.Hold = &vmHoldBody{
			Held:       vm.Held,
			Generation: app.HoldGeneration32(vm.HoldGeneration),
			HoldID:     vm.HoldID,
			Reason:     vm.HoldReason,
			Principal:  vm.HeldBy,
		}
	}
	r.RestartPolicy = string(vm.RestartPolicy)
	r.RestartStrategy = string(vm.RestartStrategy)
	r.RestartMaxTries, r.RestartTries, r.RestartGaveUp = vm.RestartMaxTries, vm.RestartTries, vm.RestartGaveUp
	if vm.HealthCheck != nil {
		r.HealthCheck = vm.HealthCheck
		r.Health = &healthResponse{
			State:       string(vm.HealthState()),
			Restarts:    vm.Health.Restarts,
			GaveUp:      vm.Health.GaveUp,
			LastFailure: vm.Health.LastFailure,
			LastError:   vm.Health.LastError,
		}
		if at := vm.Health.LastFailureAt; !at.IsZero() {
			s := at.UTC().Format(timeFormatJSON)
			r.Health.LastFailureAt = &s
		}
	}
	r.Shell = vm.Shell
	r.Init = vm.Init
	r.NestedContainers = vm.NestedContainers
	r.Env = vm.Env
	r.Secrets = vm.Secrets
	if r.Secrets == nil {
		r.Secrets = []domain.SecretInfo{}
	}
	r.Labels = vm.AllLabels()
	r.ProjectID = vm.ProjectID
	r.Endpoints = vm.Endpoints
	r.User = vm.User
	r.AdditionalGIDs = vm.AdditionalGIDs
	r.AllowRoot = vm.AllowRoot
	r.AllowRootReason = vm.AllowRootReason
	r.Shares = vm.Shares
	r.ShareMounts = svc.ShareMounts(vm)
	r.Hardware = hardwareToJSON(svc.VMHardware(context.Background(), vm))
	r.TemplateID = vm.TemplateID
	r.ScriptOverride = vm.ScriptOverride
	if vm.DNSConfig != nil {
		r.DNS = &dnsConfigBody{
			Servers: vm.DNSConfig.Servers,
			Search:  vm.DNSConfig.Search,
		}
	}
	if vm.RootSize > 0 {
		s := bytesize.Format(uint64(vm.RootSize))
		r.RootSize = &s
	}
	if vm.Draining() {
		s := vm.DrainDeadline.UTC().Format(timeFormatJSON)
		r.DrainDeadline = &s
	}
	if vm.StartedAt != nil {
		s := vm.StartedAt.UTC().Format(timeFormatJSON)
		r.StartedAt = &s
	}
	if vm.StoppedAt != nil {
		s := vm.StoppedAt.UTC().Format(timeFormatJSON)
		r.StoppedAt = &s
	}
	return r
}

// annotatedDriveResponse is driveToResponse with the drive's snapshot
// summary filled in.
func annotatedDriveResponse(ctx context.Context, svc *app.VMService, d *domain.Drive) driveResponse {
	svc.AnnotateDriveSnapshots(ctx, d)
	return driveToResponse(d)
}

func driveToResponse(d *domain.Drive) driveResponse {
	r := driveResponse{
		ID:        d.ID,
		NodeID:    d.NodeID,
		Owner:     d.Owner,
		Tags:      d.Tags,
		Name:      d.Name,
		SizeBytes: d.SizeBytes,
		MountPath: d.MountPath,
		CreatedAt: d.CreatedAt.UTC().Format(timeFormatJSON),

		Attachments: make([]driveAttachmentResponse, 0, len(d.Attachments)),

		Tier:                string(d.EffectiveTier()),
		PinHot:              d.PinHot,
		CredentialProtected: d.CredentialProtected,
		CredentialVMID:      d.CredentialVMID,
		TierUpdatedAt:       d.TierUpdatedAt,
	}
	if sn := d.Snapshots; sn != nil {
		r.SnapshotCount, r.SnapshotSpaceBytes, r.SnapshotSpaceFull = sn.Count, sn.SpaceBytes, sn.Full
	} else {
		r.SnapshotSpaceBytes = d.SnapshotSpaceBytes
		if r.SnapshotSpaceBytes == 0 {
			r.SnapshotSpaceBytes = d.SizeBytes
		}
	}
	for _, a := range d.Attachments {
		r.Attachments = append(r.Attachments, driveAttachmentResponse{VMID: a.VMID, ReadOnly: a.ReadOnly})
	}
	if len(d.Attachments) == 1 {
		vmID := d.Attachments[0].VMID
		r.VMID = &vmID
		r.ReadOnly = d.Attachments[0].ReadOnly
	}
	return r
}

func deviceToResponse(d *domain.Device) deviceResponse {
	r := deviceResponse{
		ID:            d.ID,
		Name:          d.Name,
		HostPath:      d.HostPath,
		ContainerPath: d.ContainerPath,
		Permissions:   d.Permissions,
		GID:           d.GID,
		Class:         string(d.Class),
		Shared:        d.Shared,
		CreatedAt:     d.CreatedAt.UTC().Format(timeFormatJSON),
	}
	if d.VMID != "" {
		r.VMID = &d.VMID
	}
	return r
}

func templateToResponse(t *domain.Template) templateResponse {
	return templateResponse{
		ID:        t.ID,
		Name:      t.Name,
		Distro:    t.Distro,
		Script:    t.Script,
		CreatedAt: t.CreatedAt.UTC().Format(timeFormatJSON),
		UpdatedAt: t.UpdatedAt.UTC().Format(timeFormatJSON),
	}
}

// Values of codedError.Code. They are part of the API.
const (
	codeInsufficientCapacity = "insufficient_capacity"
	codeShareSubpathNotFound = "share_subpath_not_found"
	codeShareNotPermitted    = "share_not_permitted"
	// checkHoldGeneration: a release named no hold generation, or not the
	// VM's current one.
	checkHoldGeneration = "hold_generation"
	// checkHeld: a start or resume was refused because the VM is held.
	checkHeld = "held"
)

// codedError is huma's problem response with a fixed code, for errors that
// clients have to tell apart from others with the same status.
type codedError struct {
	huma.ErrorModel
	Code string `json:"code,omitempty" doc:"Machine-readable reason for the error"`
	// Check names the precondition that failed, for 409 answers.
	Check string `json:"check,omitempty" doc:"The precondition that failed"`
}

func newCodedError(status int, code, detail string) huma.StatusError {
	return &codedError{
		ErrorModel: huma.ErrorModel{Status: status, Title: http.StatusText(status), Detail: detail},
		Code:       code,
	}
}

// checkedError is huma's problem response for a refusal with a check (see
// domain.ConflictError): check names the condition, vm_id the VM it is about.
type checkedError struct {
	huma.ErrorModel
	Check string `json:"check" doc:"Machine-readable condition that refused the request, such as name_exists or fenced"`
	VMID  string `json:"vm_id,omitempty" doc:"The VM the condition is about (for name_exists: the VM that has the name)"`
}

func mapDomainError(err error) error {
	var denied *domain.RemoteDeviceDeniedError
	var conflict *domain.ConflictError
	var status huma.StatusError
	switch {
	case errors.As(err, &status):
		// Already an answer (for example from createVMFromInput).
		return status
	case errors.As(err, &conflict):
		return &checkedError{
			ErrorModel: huma.ErrorModel{Status: http.StatusConflict, Title: http.StatusText(http.StatusConflict), Detail: err.Error()},
			Check:      conflict.Check,
			VMID:       conflict.VMID,
		}
	case errors.Is(err, app.ErrHoldGeneration):
		return &codedError{
			ErrorModel: huma.ErrorModel{Status: http.StatusConflict, Title: http.StatusText(http.StatusConflict), Detail: err.Error()},
			Code:       checkHoldGeneration,
			Check:      checkHoldGeneration,
		}
	case errors.Is(err, app.ErrHeld): // also an ErrInvalidState
		return &codedError{
			ErrorModel: huma.ErrorModel{Status: http.StatusConflict, Title: http.StatusText(http.StatusConflict), Detail: err.Error()},
			Code:       checkHeld,
			Check:      checkHeld,
		}
	case errors.Is(err, domain.ErrRemoteDeviceNotFound):
		return huma.NewError(http.StatusNotFound, err.Error())
	case errors.Is(err, domain.ErrRemoteDeviceLeased):
		return huma.NewError(http.StatusConflict, err.Error())
	case errors.As(err, &denied):
		return huma.NewError(http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrExecTokenInvalid):
		return huma.NewError(http.StatusUnauthorized, domain.ErrExecTokenInvalid.Error())
	case errors.Is(err, domain.ErrNotFound):
		return huma.NewError(http.StatusNotFound, "not found")
	case errors.Is(err, domain.ErrAlreadyExists):
		return huma.NewError(http.StatusConflict, "already exists")
	case errors.Is(err, domain.ErrInvalidState), errors.Is(err, domain.ErrConflict):
		return huma.NewError(http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrNetworkInUse):
		return huma.NewError(http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrDriveAttached):
		return huma.NewError(http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrDeviceAttached):
		return huma.NewError(http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrShareSubpathNotFound): // also an ErrValidation
		return newCodedError(http.StatusBadRequest, codeShareSubpathNotFound, err.Error())
	case errors.Is(err, domain.ErrReservedEnvKey): // also an ErrValidation
		return huma.NewError(http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, domain.ErrValidation):
		return huma.NewError(http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrShareNotPermitted): // also an ErrForbidden
		return newCodedError(http.StatusForbidden, codeShareNotPermitted, err.Error())
	case errors.Is(err, domain.ErrForbidden):
		return huma.NewError(http.StatusForbidden, err.Error())
	case errors.Is(err, domain.ErrNodeUnschedulable):
		return huma.NewError(http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, domain.ErrInsufficientCapacity):
		return newCodedError(http.StatusServiceUnavailable, codeInsufficientCapacity, err.Error())
	case errors.Is(err, domain.ErrUnavailable):
		return huma.NewError(http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, domain.ErrExecFailed):
		log.Error("exec failed", "err", err)
		return huma.NewError(http.StatusInternalServerError, err.Error())
	case errors.Is(err, domain.ErrRuntimeFailed):
		log.Error("runtime failed", "err", err)
		return huma.NewError(http.StatusInternalServerError, err.Error())
	case errors.Is(err, domain.ErrStorageFailed):
		log.Error("storage failed", "err", err)
		return huma.NewError(http.StatusInternalServerError, err.Error())
	default:
		log.Error("internal error", "err", err)
		return huma.NewError(http.StatusInternalServerError, "internal server error")
	}
}

// --- API setup ---

// NewHandler returns an http.Handler with all Nexus API routes and OpenAPI docs.
// OpenAPI spec is served at /openapi, interactive docs at /docs.
func NewHandler(svc *app.VMService, health *app.HealthService) http.Handler {
	mux := http.NewServeMux()
	registerRoutes(mux, svc, health)
	return mux
}

// registerRoutes registers every VM API route on mux and returns the huma API.
// Tests pass a recording mux to check the capability each route requires.
func registerRoutes(mux humago.Mux, svc *app.VMService, health *app.HealthService) huma.API {
	config := huma.DefaultConfig("Nexus API", "1.0.0")
	api := humago.New(mux, config)
	// Before the routes: huma takes the API's middlewares at registration.
	api.UseMiddleware(typedBodies(api))

	registerVMRoutes(api, svc)
	registerVMActivityRoutes(api, svc)
	registerExecTokenRoutes(api, svc)
	registerDriveRoutes(api, svc)
	registerDriveSnapshotRoutes(api, svc)
	registerDriveSnapshotScheduleRoutes(api, svc)
	registerDriveSnapshotSpaceRoutes(api, svc)
	registerDeviceRoutes(api, svc)
	registerTemplateRoutes(api, svc)
	registerSnapshotRoutes(api, svc)
	registerNetworkRoutes(api, svc)
	registerBackupRoutes(api, svc)
	registerPrometheusRoutes(api, svc)
	registerOwnershipRoutes(api, svc)
	registerPublishRoutes(api, svc)
	registerKeyedRoutes(api, svc)
	registerDriveCredentialRoutes(api, svc)

	// WebSocket endpoints (not supported by huma).
	mux.HandleFunc("GET /v1/vms/{id}/console", handleConsole(svc))
	mux.HandleFunc("GET /v1/vms/{id}/exec/stream", handleExecStreamWS(svc))

	// Streaming endpoints (plain text or SSE) use raw handlers.
	mux.HandleFunc("GET /v1/vms/{id}/logs", handleVMLogs(svc))
	mux.HandleFunc("GET /v1/vms/events", handleVMEvents(svc, nil))

	// Prometheus HTTP service discovery and metrics forwarding.
	mux.HandleFunc("GET /v1/sd/prometheus", handlePrometheusSD(svc))
	mux.HandleFunc("GET /v1/vms/{id}/endpoints/{name}/metrics", handleVMEndpointMetrics(svc))

	// HTTP and WebSocket proxy to VMs' preview endpoints. GET includes HEAD.
	preview := handleVMPreview(svc)
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		mux.HandleFunc(method+" /v1/vms/{id}/endpoints/{name}/proxy", preview)
		mux.HandleFunc(method+" /v1/vms/{id}/endpoints/{name}/proxy/{path...}", preview)
	}

	// The /vm slash command's completions (the command manifest is the scheduler's).
	mux.HandleFunc("GET "+VMCompletionsPath, handleVMCompletions(svc))

	// Health endpoint uses raw HandleFunc — huma doesn't support conditional
	// status codes (200/218/503) from a single operation.
	mux.HandleFunc("GET /health", handleHealth(health))
	return api
}

// RegisterVMRoutes mounts the VM service's HTTP routes (/v1/vms*, /v1/drives*, /v1/devices*,
// /v1/templates*, /v1/network*, /health) onto an existing shared http.ServeMux without
// colliding with the scheduler's routes or OpenAPI root.
func RegisterVMRoutes(mux *http.ServeMux, svc *app.VMService, health *app.HealthService) {
	RegisterVMRoutesWithForwarder(mux, svc, health, nil)
}

// RegisterVMRoutesWithForwarder mounts the VM service's HTTP routes onto mux and,
// when fwd is non-nil, transparently proxies non-local /v1/vms/{ref}... requests
// (HTTP, SSE, and WebSocket) to the owning cluster node.
func RegisterVMRoutesWithForwarder(mux *http.ServeMux, svc *app.VMService, health *app.HealthService, fwd VMPeerResolver) {
	vmHandler := NewHandler(svc, health)
	vmRefHandler := vmPeerForwardMiddleware(vmHandler, svc, fwd)
	mux.Handle("/v1/vms", vmListAggregateMiddleware(vmHandler, svc, fwd))
	mux.Handle("/v1/vms/", vmRefHandler)
	mux.Handle("GET "+VMCompletionsPath, vmHandler)
	mux.Handle("POST /v1/vms/{id}/stop", withoutDeadlines(vmRefHandler))
	// Export, import and migrate run as long as their archives take, also
	// when forwarded to the VM's node.
	mux.Handle("POST /v1/vms/{id}/export", withoutDeadlines(vmRefHandler))
	mux.Handle("POST /v1/vms/{id}/migrate", withoutDeadlines(vmRefHandler))
	mux.Handle("POST /v1/vms/import", withoutDeadlines(vmRefHandler))
	// The cluster-wide event stream fans in from peers itself; it is never
	// forwarded as if "events" were a VM.
	mux.Handle("GET /v1/vms/events", handleVMEvents(svc, fwd))
	// Conditional cleanup of a VM is forwarded to the VM's node.
	mux.Handle("POST /v1/keyed/vms/{vm_id}/conditional-delete", vmRefHandler)
	for _, pat := range []string{
		"/v1/drives",
		"/v1/drives/",
		"/v1/drive-snapshots",
		"/v1/drive-snapshots/",
		"/v1/drive-snapshot-schedules",
		"/v1/drive-snapshot-schedules/",
		"/v1/devices",
		"/v1/devices/",
		"/v1/templates",
		"/v1/templates/",
		"/v1/network",
		"/v1/network/",
		"/v1/networks",
		"/v1/networks/",
		"/v1/vpn/",
		// Keyed creates and conditional cleanup run on this node.
		"/v1/keyed/",
		// Prometheus discovery lists this node's VMs; it is never forwarded.
		"GET /v1/sd/prometheus",
		// This node's endpoint publishing; never forwarded.
		"/v1/node/publish",
		// The host shares this node offers; never forwarded.
		"GET /v1/host-shares",
		"/health",
	} {
		mux.Handle(pat, vmHandler)
	}
}

// withoutDeadlines lifts the server's read and write timeouts from a request
// that may legitimately outlast them, here or on the peer it is forwarded to.
func withoutDeadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clearDeadlines(w)
		next.ServeHTTP(w, r)
	})
}

// clearDeadlines lifts the server's read and write timeouts from a request.
func clearDeadlines(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	clearWriteDeadline(w)
}

func handleHealth(health *app.HealthService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		report := health.Status()

		var statusCode int
		switch report.Status {
		case app.StatusHealthy:
			statusCode = http.StatusOK
		case app.StatusDegraded:
			statusCode = 218
		default:
			statusCode = http.StatusServiceUnavailable
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		json.NewEncoder(w).Encode(report) //nolint:errcheck
	}
}

// --- VM routes ---

func registerVMRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-vm",
		Method:        http.MethodPost,
		Path:          "/v1/vms",
		Summary:       "Create a VM",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, input *CreateVMInput) (*VMOutput, error) {
		if input.Body.IdempotencyKey != "" {
			return nil, errKeyOnLegacyCreate("/v1/keyed/vms")
		}
		if input.Body.ExecToken || input.Body.ExecTokenTTLSec != nil {
			if files, ferr := toSecretFiles(input.Body.SecretFiles); ferr == nil {
				domain.WipeSecretFiles(files)
			}
			return nil, newCodedError(http.StatusBadRequest, "exec_token_unsupported",
				"exec_token is only accepted on POST /v1/keyed/vms")
		}
		vm, err := createVMFromInput(ctx, svc, input)
		if err != nil {
			return nil, mapDomainError(err)
		}

		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-vms",
		Method:      http.MethodGet,
		Path:        "/v1/vms",
		Summary:     "List VMs",
		Description: "Lists VMs with their endpoints. The read-only right vm:read is enough (any nexus capability also works); " +
			"env is left out unless the caller has vm:launch or vm:exec for the VM.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *ListVMsInput) (*VMListOutput, error) {
		filter := domain.VMFilter{
			NodeID:   input.NodeID,
			Tags:     input.Tag,
			TagMatch: input.TagMatch,
		}

		vms, err := svc.ListVMs(ctx, filter)
		if err != nil {
			return nil, mapDomainError(err)
		}

		resp := make([]vmResponse, 0, len(vms))
		for _, vm := range vms {
			r := vmToResponse(svc, vm)
			if input.Hardware && r.Hardware == nil {
				continue
			}
			resp = append(resp, r)
		}
		return &VMListOutput{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-vm",
		Method:      http.MethodGet,
		Path:        "/v1/vms/{id}",
		Summary:     "Get a VM",
		Description: "Gets a VM with its endpoints. The read-only right vm:read is enough (any nexus capability also works); " +
			"env is left out unless the caller has vm:launch or vm:exec for the VM.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *VMPathInput) (*VMOutput, error) {
		vm, err := svc.GetVM(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-vm",
		Method:        http.MethodDelete,
		Path:          "/v1/vms/{id}",
		Summary:       "Delete a VM",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, input *VMPathInput) (*struct{}, error) {
		if err := svc.DeleteVM(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "start-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/start",
		Summary:     "Start a VM",
		Description: "Starts a created or stopped VM. secret_files replaces the VM's secret files for this run; " +
			"without it, the run gets the files given at create (or kept for a restart), if any. Restarting a VM " +
			"with new secret files is a stop and a start with secret_files. A held VM is refused with 409 and " +
			"check held until its hold is released.",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, input *StartVMInput) (*struct{}, error) {
		opts, err := startOptions(input.Body)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if err := svc.StartVMWithOptions(ctx, input.ID, opts); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	vmAction := func(id, method, path, summary, desc string, fn func(context.Context, string) (*domain.VM, error)) {
		huma.Register(api, huma.Operation{
			OperationID: id,
			Method:      method,
			Path:        path,
			Summary:     summary,
			Description: desc,
			Tags:        []string{"VMs"},
		}, func(ctx context.Context, input *VMPathInput) (*VMOutput, error) {
			vm, err := fn(ctx, input.ID)
			if err != nil {
				return nil, mapDomainError(err)
			}
			return &VMOutput{Body: vmToResponse(svc, vm)}, nil
		})
	}
	vmAction("pause-vm", http.MethodPost, "/v1/vms/{id}/pause", "Pause a VM",
		"Freezes a running VM's processes in place; it keeps its memory and state and is reported as paused.", svc.PauseVM)
	vmAction("resume-vm", http.MethodPost, "/v1/vms/{id}/resume", "Resume a paused VM",
		"Thaws a paused VM. A held VM is refused with 409 and check held until its hold is released.", svc.ResumeVM)
	huma.Register(api, huma.Operation{
		OperationID: "hold-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/hold",
		Summary:     "Hold a VM",
		Description: "Until the hold is released, nothing starts or resumes the VM: no restart policy, health restart, " +
			"reaper, start or resume. Stop and delete still work. Kept across daemon restarts. Each new hold " +
			"increments hold_generation; holding a held VM returns its current hold.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *HoldVMInput) (*VMOutput, error) {
		vm, err := svc.HoldVM(ctx, input.ID, input.Body.opts())
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "interrupt-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/interrupt",
		Summary:     "Interrupt a VM",
		Description: "Holds the VM and, if it is running, pauses it, in one call. Releasing the hold then stops it " +
			"(a fresh launch next time); release with resume to continue the interrupted command.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *HoldVMInput) (*VMOutput, error) {
		vm, err := svc.InterruptVM(ctx, input.ID, input.Body.opts())
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "release-vm",
		Method:      http.MethodDelete,
		Path:        "/v1/vms/{id}/hold",
		Summary:     "Release a VM's hold",
		Description: "Ends the hold named by its generation (?generation=N or the body); a missing or stale " +
			"generation is refused with 409 and check hold_generation, unless force. A paused VM is stopped " +
			"first, so its next start is a fresh launch; with resume it is thawed instead, continuing the " +
			"interrupted command. A VM that is not paused is not started.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *ReleaseVMInput) (*VMOutput, error) {
		opts := app.ReleaseOptions{Force: input.Force, Resume: input.Resume}
		gen := input.Generation
		if input.Body != nil {
			opts.Force = opts.Force || input.Body.Force
			opts.Resume = opts.Resume || input.Body.Resume
			if input.Body.Generation != 0 {
				gen = input.Body.Generation
			}
		}
		opts.Generation = gen
		vm, err := svc.ReleaseVM(ctx, input.ID, opts)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "stop-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/stop",
		Summary:     "Stop a VM",
		Description: "Sends the VM's stop signal and kills it if it has not exited within its grace period. " +
			"Waits and returns 204, or with async returns 202 at once. Repeating a stop sends no second signal; " +
			"a grace_sec then may shorten the remaining time but not extend it. force kills the VM at once, " +
			"also cutting short a stop in progress. The VM then stays stopped, whatever its restart policy and " +
			"also across daemon restarts, until it is started explicitly.",
		DefaultStatus: http.StatusNoContent,
		Responses: map[string]*huma.Response{
			"202": {Description: "Stop signal sent; the VM is draining"},
		},
		Tags: []string{"VMs"},
		// No read deadline: net/http cancels the request when one passes,
		// even after the body was read, and a stop can take an hour.
		BodyReadTimeout: -1,
	}, func(ctx context.Context, input *StopVMInput) (*StopVMOutput, error) {
		var opts app.StopVMOptions
		if input.Body != nil {
			opts = app.StopVMOptions{GraceSec: input.Body.GraceSec, Async: input.Body.Async, Force: input.Body.Force}
		}
		if err := svc.StopVMWithOptions(ctx, input.ID, opts); err != nil {
			return nil, mapDomainError(err)
		}
		if opts.Async {
			return &StopVMOutput{Status: http.StatusAccepted}, nil
		}
		return &StopVMOutput{Status: http.StatusNoContent}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "exec-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/exec",
		Summary:     "Execute a command in a VM",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *ExecVMInput) (*ExecOutput, error) {
		result, err := svc.ExecVM(ctx, input.ID, input.Body.Cmd)
		if err != nil {
			return nil, mapDomainError(domain.ExecTokenError(ctx, err))
		}
		return &ExecOutput{Body: execResponse{
			ExitCode: result.ExitCode,
			Stdout:   result.Stdout,
			Stderr:   result.Stderr,
		}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "patch-vm",
		Method:      http.MethodPatch,
		Path:        "/v1/vms/{id}",
		Summary:     "Update VM settings",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *PatchVMInput) (*VMOutput, error) {
		if input.Body.RunsAs != nil {
			if err := domain.ValidateRunsAs(*input.Body.RunsAs); err != nil {
				return nil, mapDomainError(err)
			}
		}
		var deviceClasses []domain.DeviceClass
		if input.Body.DeviceClasses != nil {
			dc, err := app.NormalizeVMDeviceClasses(*input.Body.DeviceClasses)
			if err != nil {
				return nil, mapDomainError(err)
			}
			deviceClasses = dc
		}
		if input.Body.DeviceClasses != nil {
			// Before the other settings, so a refusal (running VM) changes nothing.
			if _, err := svc.SetVMDeviceClasses(ctx, input.ID, deviceClasses); err != nil {
				return nil, mapDomainError(err)
			}
		}
		if input.Body.StopGraceSec != nil {
			// First, so an invalid value changes nothing.
			if _, err := svc.UpdateStopGrace(ctx, input.ID, *input.Body.StopGraceSec); err != nil {
				return nil, mapDomainError(err)
			}
		}
		if input.Body.RootSize != "" {
			sizeBytes, err := bytesize.Parse(input.Body.RootSize)
			if err != nil {
				return nil, huma.NewError(http.StatusBadRequest, err.Error())
			}
			if err := svc.ExpandRootSize(ctx, input.ID, int64(sizeBytes)); err != nil {
				return nil, mapDomainError(err)
			}
		}
		if input.Body.Shell != nil {
			if _, err := svc.UpdateShell(ctx, input.ID, *input.Body.Shell); err != nil {
				return nil, mapDomainError(err)
			}
		}
		// Last, so the other settings are not refused once it names the caller.
		if input.Body.RunsAs != nil {
			if _, err := svc.UpdateRunsAs(ctx, input.ID, *input.Body.RunsAs); err != nil {
				return nil, mapDomainError(err)
			}
		}
		vm, err := svc.GetVM(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "set-vm-owner",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/owner",
		Summary:     "Reassign a stopped VM's owner",
		Description: "Hands a stopped VM to another principal in place, keeping its ID, tags, drives, shares and node. " +
			"Only an operator may call it: a rule granting \"*\" or node:admin, the local host or a cluster peer. " +
			"expected_owner must match the stored owner (\"\" for none), or the call is refused with 409. " +
			"The VM must fit the new owner's quotas, every attached drive must be usable by it, and every restricted " +
			"host share granted to it, whatever host-share-start-check says. Nothing else changes hands.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *SetVMOwnerInput) (*VMOutput, error) {
		if input.Body.ExpectedOwner == nil {
			return nil, huma.NewError(http.StatusBadRequest, "expected_owner is required (\"\" for a VM without an owner)")
		}
		vm, err := svc.SetVMOwner(ctx, input.ID, input.Body.Owner, *input.Body.ExpectedOwner)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-restart-policy",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/restart-policy",
		Summary:     "Update VM restart policy",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *UpdateRestartPolicyInput) (*VMOutput, error) {
		vm, err := svc.UpdateRestartPolicyWithLimit(ctx, input.ID,
			domain.RestartPolicy(input.Body.RestartPolicy),
			domain.RestartStrategy(input.Body.RestartStrategy),
			input.Body.RestartMaxTries)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-health-check",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/health-check",
		Summary:     "Set or remove a VM's health check",
		Description: "Replaces the whole check and forgets earlier health restarts. It applies at once; " +
			"the VM need not be stopped. Setting a command also needs permission to run commands in the VM.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, input *UpdateHealthCheckInput) (*VMOutput, error) {
		check := &input.Body.HealthCheck
		if input.Body.Disabled {
			if !reflect.ValueOf(*check).IsZero() {
				return nil, huma.NewError(http.StatusBadRequest, "disabled can't be combined with other fields")
			}
			check = nil
		}
		vm, err := svc.UpdateHealthCheck(ctx, input.ID, check)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-env",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/env",
		Summary:     "Replace all VM environment variables",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *UpdateEnvInput) (*VMOutput, error) {
		vm, err := svc.UpdateEnv(ctx, input.ID, input.Body.Env)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "patch-env",
		Method:      http.MethodPatch,
		Path:        "/v1/vms/{id}/env",
		Summary:     "Set or unset individual VM environment variables, keeping the rest",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *PatchEnvInput) (*VMOutput, error) {
		vm, err := svc.PatchEnv(ctx, input.ID, input.Body.Set, input.Body.Unset)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-shares",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/shares",
		Summary:     "Replace all VM host shares (requires stopped VM)",
		Description: "Shares configured with auto_attach are always kept. The next start uses the new mounts. The VM keeps its ID, network address, drives, devices, environment and root filesystem.",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *UpdateSharesInput) (*VMOutput, error) {
		vm, err := svc.UpdateShares(ctx, input.ID, input.Body.Shares)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "patch-shares",
		Method:      http.MethodPatch,
		Path:        "/v1/vms/{id}/shares",
		Summary:     "Attach or detach individual VM host shares, keeping the rest (requires stopped VM)",
		Description: "Detaching a share that the VM doesn't have does nothing; detaching an auto_attach share is refused.",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *PatchSharesInput) (*VMOutput, error) {
		vm, err := svc.PatchShares(ctx, input.ID, input.Body.Add, input.Body.Remove)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-host-shares",
		Method:      http.MethodGet,
		Path:        "/v1/host-shares",
		Summary:     "List the host shares this node offers, and which the caller may attach",
		Description: "Lists every host share in this node's configuration, sorted by name: its container path, " +
			"whether VMs can write to it, whether subpaths may be attached, whether it is restricted, and whether " +
			"the caller may attach it (attachable; attachable_subpaths when a share_scope limits the caller to some " +
			"subpaths). Attaching any share also needs vm:launch on the VM. The host path is never shown.",
		Tags: []string{"VMs"},
	}, func(ctx context.Context, _ *struct{}) (*HostShareListOutput, error) {
		return &HostShareListOutput{Body: svc.ListHostShares(ctx)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-image",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/image",
		Summary:     "Update VM image (requires stopped VM)",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *UpdateImageInput) (*VMOutput, error) {
		vm, err := svc.UpdateImageWithOptions(ctx, input.ID, input.Body.Image, app.UpdateImageOptions{
			AllowRoot: input.Body.AllowRoot, AllowRootReason: input.Body.AllowRootReason,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-resources",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/resources",
		Summary:     "Update VM CPU cores and memory (requires stopped VM)",
		Description: "Sets cores, memory (memory_mib, or memory_gib in whole GiB) or both; the next start applies them. The VM keeps its ID, network address, drives, devices, environment and root filesystem.",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *UpdateResourcesInput) (*VMOutput, error) {
		memoryMiB, err := domain.ResolveMemoryMiB(input.Body.MemoryMiB, input.Body.MemoryGiB)
		if err != nil {
			return nil, huma.NewError(http.StatusBadRequest, err.Error())
		}
		vm, err := svc.UpdateResources(ctx, input.ID, input.Body.Cores, memoryMiB)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-tags",
		Method:      http.MethodPut,
		Path:        "/v1/vms/{id}/tags",
		Summary:     "Update VM tags",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *UpdateTagsInput) (*VMOutput, error) {
		vm, err := svc.SetTags(ctx, input.ID, input.Body.Tags)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})

	sse.Register(api, huma.Operation{
		OperationID: "exec-stream-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/exec/stream",
		Summary:     "Stream command output from a VM",
		Tags:        []string{"VMs"},
		Middlewares: huma.Middlewares{requireExec(api, svc), withoutWriteDeadline},
	}, map[string]any{
		"stdout": stdoutData{},
		"stderr": stderrData{},
		"exit":   exitData{},
	}, func(ctx context.Context, input *ExecVMInput, send sse.Sender) {
		var mu sync.Mutex
		stdoutW := &sseWriter{
			send: send,
			makeMsg: func(s string) sse.Message {
				return sse.Message{Data: stdoutData{Data: s}}
			},
			mu: &mu,
		}
		stderrW := &sseWriter{
			send: send,
			makeMsg: func(s string) sse.Message {
				return sse.Message{Data: stderrData{Data: s}}
			},
			mu: &mu,
		}

		exitCode, err := svc.ExecStreamVM(ctx, input.ID, input.Body.Cmd, stdoutW, stderrW)
		if err != nil {
			err = domain.ExecTokenError(ctx, err)
			exit := exitData{ExitCode: -1}
			if ctx.Err() == nil || errors.Is(err, domain.ErrExecTokenInvalid) { // not just the caller giving up
				exit.Error = mapDomainError(err).Error()
			}
			mu.Lock()
			send(sse.Message{Data: exit}) //nolint:errcheck
			mu.Unlock()
			return
		}

		mu.Lock()
		send(sse.Message{Data: exitData{ExitCode: exitCode}}) //nolint:errcheck
		mu.Unlock()
	})

	huma.Register(api, huma.Operation{
		OperationID: "sync-vm-shell",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/sync-shell",
		Summary:     "Detect and sync VM shell",
		Description: "Detects the root user's default shell inside the running VM and persists it.",
		Tags:        []string{"VMs"},
	}, func(ctx context.Context, input *VMPathInput) (*VMOutput, error) {
		vm, err := svc.SyncShell(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VMOutput{Body: vmToResponse(svc, vm)}, nil
	})
}

// requireExec answers 403 when the caller may not run commands in the VM. An
// event stream has sent its 200 before the service can refuse.
func requireExec(api huma.API, svc *app.VMService) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		if err := svc.CheckExec(ctx.Context(), ctx.Param("id")); errors.Is(err, domain.ErrForbidden) {
			huma.WriteErr(api, ctx, http.StatusForbidden, err.Error()) //nolint:errcheck
			return
		}
		next(ctx)
	}
}

// --- Drive routes ---

func registerDriveRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-drive",
		Method:        http.MethodPost,
		Path:          "/v1/drives",
		Summary:       "Create a drive",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Drives"},
	}, func(ctx context.Context, input *CreateDriveInput) (*DriveOutput, error) {
		if input.Body.IdempotencyKey != "" {
			return nil, errKeyOnLegacyCreate("/v1/keyed/drives")
		}
		d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
			Owner:     input.Body.Owner,
			Name:      input.Body.Name,
			Size:      input.Body.Size,
			MountPath: input.Body.MountPath,
			Tags:      input.Body.Tags,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-drives",
		Method:      http.MethodGet,
		Path:        "/v1/drives",
		Summary:     "List drives",
		Tags:        []string{"Drives"},
	}, func(ctx context.Context, input *struct{}) (*DriveListOutput, error) {
		drives, err := svc.ListDrives(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		svc.AnnotateDriveSnapshots(ctx, drives...)
		resp := make([]driveResponse, len(drives))
		for i, d := range drives {
			resp[i] = driveToResponse(d)
		}
		return &DriveListOutput{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-drive",
		Method:      http.MethodGet,
		Path:        "/v1/drives/{id}",
		Summary:     "Get a drive",
		Tags:        []string{"Drives"},
	}, func(ctx context.Context, input *DrivePathInput) (*DriveOutput, error) {
		d, err := svc.GetDrive(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-drive",
		Method:        http.MethodDelete,
		Path:          "/v1/drives/{id}",
		Summary:       "Delete a drive",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Drives"},
	}, func(ctx context.Context, input *DrivePathInput) (*struct{}, error) {
		if err := svc.DeleteDrive(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "set-drive-owner",
		Method:      http.MethodPut,
		Path:        "/v1/drives/{id}/owner",
		Summary:     "Assign a drive's owner and tags",
		Description: "Replaces the drive's owner and tags, which decide which vm_scope covers it. " +
			"Only an operator may call it: a rule granting \"*\" or node:admin, the local host or a cluster peer. " +
			"Drives without an owner are refused to everyone else until one is assigned.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, input *DriveOwnerInput) (*DriveOutput, error) {
		d, err := svc.SetDriveOwner(ctx, input.ID, input.Body.Owner, input.Body.Tags)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "resize-drive",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{id}/resize",
		Summary:     "Resize a drive",
		Description: "Grows or shrinks a drive, live: it may stay attached to running VMs. " +
			"Moves the volume's quota limit and its snapshot group's limit, then records the new size. " +
			"Growing needs room in the owner's storage quota. Shrinking fails with 400 when the drive " +
			"uses more than the new size, and with 409 when its usage can't be measured or the drive is cold.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, input *ResizeDriveInput) (*DriveOutput, error) {
		d, err := svc.ResizeDrive(ctx, input.ID, input.Body.Size)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "set-drive-pin-hot",
		Method:      http.MethodPut,
		Path:        "/v1/drives/{id}/pin-hot",
		Summary:     "Pin or unpin a drive on the hot tier",
		Description: "Sets or clears pin_hot. Idle tiering never moves a pinned drive " +
			"to the cold tier. Pinning a cold drive does not stage it back immediately.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, input *DrivePinHotInput) (*DriveOutput, error) {
		d, err := svc.SetDrivePinHot(ctx, input.ID, input.Body.PinHot)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "stage-drive-hot",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{id}/stage-hot",
		Summary:     "Stage a cold drive back to the hot tier now",
		Description: "Receives a cold drive's stream back into a hot volume now instead of when it is " +
			"next used. Does nothing to a hot drive. Fails with 409 when drive tiering is off.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, input *DrivePathInput) (*DriveOutput, error) {
		d, err := svc.StageDriveHot(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DriveOutput{Body: annotatedDriveResponse(ctx, svc, d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "attach-drive",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{id}/attach",
		Summary:     "Attach drive to VM",
		Description: "Attaches the drive to a stopped VM. A drive may be attached " +
			"read-only to any number of VMs plus writable to at most one; a second " +
			"writable attachment returns 409.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, input *AttachDriveInput) (*StatusOutput, error) {
		if err := svc.AttachDriveWithOptions(ctx, input.ID, input.Body.VMID,
			app.AttachDriveOptions{ReadOnly: input.Body.ReadOnly}); err != nil {
			return nil, mapDomainError(err)
		}
		return &StatusOutput{Body: statusBody{Status: "ok"}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "detach-drive",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{id}/detach",
		Summary:     "Detach drive from VM",
		Description: "Detaches the drive from one VM, which must be stopped. Other VMs " +
			"attached to the drive keep it. vm_id is required when the drive is " +
			"attached to several VMs.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, input *DetachDriveInput) (*StatusOutput, error) {
		if err := svc.DetachDriveFromVM(ctx, input.ID, input.VMID); err != nil {
			return nil, mapDomainError(err)
		}
		return &StatusOutput{Body: statusBody{Status: "ok"}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "clone-drive",
		Method:      http.MethodPost,
		Path:        "/v1/drives/clone",
		Summary:     "Clone a drive from a source volume",
		Description: "CSI-shaped clone-from-snapshot operation. Maps 1:1 to a k8s " +
			"PersistentVolumeClaim with a VolumeSnapshot dataSource. The source drive " +
			"may be detached, attached read-only, or attached to a stopped VM; a source " +
			"attached read-write to a running VM returns 409 unless allow_live is set, " +
			"which gives a crash-consistent clone only. A source in a snapshot group " +
			"(one with snapshots) can't be cloned copy-on-write; it returns 409 before " +
			"copying anything unless allow_full_copy is set, which copies all its data. " +
			"When snapshot_name is set, the intermediate VolumeSnapshot " +
			"is retained (caller-owned lifecycle); when omitted, an ephemeral snapshot " +
			"is created and deleted after the clone completes. The response echoes " +
			"source_volume_ref and (when retained) snapshot_name for the immediate " +
			"caller's bookkeeping; this provenance is NOT persisted, so subsequent " +
			"GET /v1/drives/{id} calls return the standard drive shape only.",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Drives"},
	}, func(ctx context.Context, input *CloneDriveInput) (*CloneDriveOutput, error) {
		d, err := svc.CloneDrive(ctx, app.CloneDriveParams{
			SourceVolumeRef: input.Body.SourceVolumeRef,
			Name:            input.Body.Name,
			MountPath:       input.Body.MountPath,
			SnapshotName:    input.Body.SnapshotName,
			AllowLive:       input.Body.AllowLive,
			AllowFullCopy:   input.Body.AllowFullCopy,
			Tags:            input.Body.Tags,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		resp := cloneDriveResponse{
			ID:              d.ID,
			Name:            d.Name,
			SizeBytes:       d.SizeBytes,
			MountPath:       d.MountPath,
			CreatedAt:       d.CreatedAt.UTC().Format(timeFormatJSON),
			SourceVolumeRef: input.Body.SourceVolumeRef,
		}
		if input.Body.SnapshotName != "" {
			resp.SnapshotName = input.Body.SnapshotName
		}
		return &CloneDriveOutput{Body: resp}, nil
	})
}

// --- Device routes ---

func registerDeviceRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-device",
		Method:        http.MethodPost,
		Path:          "/v1/devices",
		Summary:       "Create a device mapping",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Devices"},
	}, func(ctx context.Context, input *CreateDeviceInput) (*DeviceOutput, error) {
		d, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{
			Name:          input.Body.Name,
			HostPath:      input.Body.HostPath,
			ContainerPath: input.Body.ContainerPath,
			Permissions:   input.Body.Permissions,
			GID:           input.Body.GID,
			Shared:        input.Body.Shared,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DeviceOutput{Body: deviceToResponse(d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-devices",
		Method:      http.MethodGet,
		Path:        "/v1/devices",
		Summary:     "List devices",
		Tags:        []string{"Devices"},
	}, func(ctx context.Context, input *struct{}) (*DeviceListOutput, error) {
		devices, err := svc.ListDevices(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		resp := make([]deviceResponse, len(devices))
		for i, d := range devices {
			resp[i] = deviceToResponse(d)
		}
		return &DeviceListOutput{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-device",
		Method:      http.MethodGet,
		Path:        "/v1/devices/{id}",
		Summary:     "Get a device",
		Tags:        []string{"Devices"},
	}, func(ctx context.Context, input *DevicePathInput) (*DeviceOutput, error) {
		d, err := svc.GetDevice(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &DeviceOutput{Body: deviceToResponse(d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-device",
		Method:        http.MethodDelete,
		Path:          "/v1/devices/{id}",
		Summary:       "Delete a device mapping",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Devices"},
	}, func(ctx context.Context, input *DevicePathInput) (*struct{}, error) {
		if err := svc.DeleteDevice(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "attach-device",
		Method:      http.MethodPost,
		Path:        "/v1/devices/{id}/attach",
		Summary:     "Attach device to VM",
		Tags:        []string{"Devices"},
	}, func(ctx context.Context, input *AttachDeviceInput) (*StatusOutput, error) {
		if err := svc.AttachDevice(ctx, input.ID, input.Body.VMID); err != nil {
			return nil, mapDomainError(err)
		}
		return &StatusOutput{Body: statusBody{Status: "ok"}}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "detach-device",
		Method:      http.MethodPost,
		Path:        "/v1/devices/{id}/detach",
		Summary:     "Detach device from VM",
		Tags:        []string{"Devices"},
	}, func(ctx context.Context, input *DevicePathInput) (*StatusOutput, error) {
		if err := svc.DetachDevice(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return &StatusOutput{Body: statusBody{Status: "ok"}}, nil
	})
}

// --- Template routes ---

func registerTemplateRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-template",
		Method:        http.MethodPost,
		Path:          "/v1/templates",
		Summary:       "Create a provisioning template",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Templates"},
	}, func(ctx context.Context, input *CreateTemplateInput) (*TemplateOutput, error) {
		t, err := svc.CreateTemplate(ctx, domain.CreateTemplateParams{
			Name:   input.Body.Name,
			Distro: input.Body.Distro,
			Script: input.Body.Script,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &TemplateOutput{Body: templateToResponse(t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-templates",
		Method:      http.MethodGet,
		Path:        "/v1/templates",
		Summary:     "List provisioning templates",
		Tags:        []string{"Templates"},
	}, func(ctx context.Context, input *struct{}) (*TemplateListOutput, error) {
		templates, err := svc.ListTemplates(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		resp := make([]templateResponse, len(templates))
		for i, t := range templates {
			resp[i] = templateToResponse(t)
		}
		return &TemplateListOutput{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-template",
		Method:      http.MethodGet,
		Path:        "/v1/templates/{ref}",
		Summary:     "Get a provisioning template",
		Tags:        []string{"Templates"},
	}, func(ctx context.Context, input *TemplatePathInput) (*TemplateOutput, error) {
		t, err := svc.GetTemplate(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &TemplateOutput{Body: templateToResponse(t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-template",
		Method:      http.MethodPut,
		Path:        "/v1/templates/{ref}",
		Summary:     "Update a provisioning template",
		Tags:        []string{"Templates"},
	}, func(ctx context.Context, input *UpdateTemplateInput) (*TemplateOutput, error) {
		t, err := svc.UpdateTemplate(ctx, input.ID, domain.CreateTemplateParams{
			Name:   input.Body.Name,
			Distro: input.Body.Distro,
			Script: input.Body.Script,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &TemplateOutput{Body: templateToResponse(t)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-template",
		Method:        http.MethodDelete,
		Path:          "/v1/templates/{ref}",
		Summary:       "Delete a provisioning template",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Templates"},
	}, func(ctx context.Context, input *TemplatePathInput) (*struct{}, error) {
		if err := svc.DeleteTemplate(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})
}

// --- Backup routes ---

func registerBackupRoutes(api huma.API, svc *app.VMService) {
	// Export and import stream the archive through the raw request and
	// response, so neither is held in memory, and run as long as the archive
	// takes: the server's read and write timeouts are lifted for them.
	huma.Register(api, huma.Operation{
		OperationID: "export-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/export",
		Summary:     "Export a stopped VM as a backup archive",
		Description: "Streams a tar.zst archive. An error found before the archive starts is answered with " +
			"its status; one found later ends the response before the archive is complete.",
		Tags: []string{"Backup"},
	}, func(ctx context.Context, input *struct {
		ID             string `path:"id" doc:"VM ID or name"`
		IncludeDevices bool   `query:"include_devices" default:"false" doc:"Include device mappings"`
	}) (*huma.StreamResponse, error) {
		return &huma.StreamResponse{
			Body: func(hctx huma.Context) {
				r, w := humago.Unwrap(hctx)
				liftDeadlines(w)
				out := &lazyArchiveWriter{w: w}
				if err := svc.ExportVM(r.Context(), input.ID, input.IncludeDevices, out); err != nil {
					if !out.started {
						writeStatusError(w, mapDomainError(err))
						return
					}
					log.Warn("export failed after the archive started", "vm", input.ID, "err", err)
					// The status is sent; aborting tells the client the
					// archive is incomplete instead of ending it cleanly.
					panic(http.ErrAbortHandler)
				}
				if !out.started {
					out.begin()
				}
			},
		}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "import-vm",
		Method:        http.MethodPost,
		Path:          "/v1/vms/import",
		Summary:       "Import a VM from a backup archive",
		Description:   "The archive is read as a stream. The body may not be larger than the daemon's import-max-size.",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Backup"},
		Middlewares:   huma.Middlewares{streamImport(svc)},
	}, func(ctx context.Context, input *importVMInput) (*importVMOutput, error) {
		// streamImport answers every request; this only documents the operation.
		return nil, huma.Error500InternalServerError("import is handled by its stream handler")
	})

	huma.Register(api, huma.Operation{
		OperationID: "migrate-vm",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/migrate",
		Summary:     "Migrate a VM/container to a cluster peer",
		Tags:        []string{"Backup"},
		// A migration takes as long as its archive takes to send: no read
		// deadline (net/http cancels a request when one passes, also after the
		// body was read) and no write deadline.
		BodyReadTimeout: -1,
		Middlewares:     huma.Middlewares{withoutDeadlinesMiddleware},
	}, func(ctx context.Context, input *struct {
		ID   string `path:"id" doc:"VM ID or name"`
		Body struct {
			TargetNode string `json:"target_node,omitempty" doc:"Configured cluster peer name"`
			TargetURL  string `json:"target_url,omitempty" doc:"Explicit destination daemon base URL"`
			Start      *bool  `json:"start,omitempty" doc:"Restart on destination if VM was running (default true)"`
		}
	}) (*struct{ Body domain.MigratedWorkload }, error) {
		wantStart := true
		if input.Body.Start != nil {
			wantStart = *input.Body.Start
		}
		res, err := svc.MigrateVM(ctx, input.ID, input.Body.TargetNode, input.Body.TargetURL, wantStart)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &struct{ Body domain.MigratedWorkload }{Body: *res}, nil
	})
}

// --- Network routes ---

func registerNetworkRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "reset-network",
		Method:      http.MethodPost,
		Path:        "/v1/network/reset",
		Summary:     "Reset network bridge and CNI state",
		Tags:        []string{"Network"},
	}, func(ctx context.Context, input *struct{}) (*StatusOutput, error) {
		if err := svc.ResetNetwork(ctx); err != nil {
			return nil, mapDomainError(err)
		}
		return &StatusOutput{Body: statusBody{Status: "ok"}}, nil
	})
	registerVirtualNetworkRoutes(api, svc)
}

// --- Ownership routes ---

// ReconcileOutput is the response of POST /v1/node/reconcile.
type ReconcileOutput struct {
	Body domain.ReconcileReport
}

func registerOwnershipRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "reconcile-node",
		Method:      http.MethodPost,
		Path:        "/v1/node/reconcile",
		Summary:     "Reconcile this node's VMs with cluster ownership",
		Description: "Compares this node's VMs, drives and ownership holds with the cluster's records. " +
			"Deletes only what the cluster explains (a VM moved away by a committed move, an incoming copy of an aborted move) " +
			"and reports, never deletes, anything it cannot explain. With dry_run it changes nothing.",
		Tags: []string{"Cluster"},
	}, func(ctx context.Context, input *struct {
		DryRun bool `query:"dry_run" doc:"Report what would be done without changing anything"`
	}) (*ReconcileOutput, error) {
		rep, err := svc.ReconcileOwnership(ctx, input.DryRun)
		if err != nil && len(rep.Done) == 0 && len(rep.Unexplained) == 0 {
			return nil, mapDomainError(err)
		}
		if err != nil {
			log.Warn("ownership reconcile finished with errors", "err", err)
		}
		return &ReconcileOutput{Body: rep}, nil
	})
}

// --- Prometheus routes ---

func registerPrometheusRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "prometheus-targets",
		Method:      http.MethodGet,
		Path:        "/v1/prometheus/targets",
		Summary:     "Prometheus HTTP service discovery targets",
		Description: "Returns running VMs as Prometheus scrape targets in HTTP SD format.",
		Tags:        []string{"Prometheus"},
	}, func(ctx context.Context, input *struct{}) (*PrometheusTargetsOutput, error) {
		vms, err := svc.ListVMs(ctx, domain.VMFilter{})
		if err != nil {
			return nil, mapDomainError(err)
		}

		metricsPort := svc.MetricsPort()
		var targets []prometheusTarget
		for _, vm := range vms {
			if vm.State != domain.VMStateRunning || vm.IP == "" {
				continue
			}
			labels := map[string]string{
				"__meta_nexus_vm_id":    vm.ID,
				"__meta_nexus_vm_name":  vm.Name,
				"__meta_nexus_vm_state": string(vm.State),
			}
			for _, tag := range vm.Tags {
				labels["__meta_nexus_vm_tag_"+tag] = "true"
			}
			targets = append(targets, prometheusTarget{
				Targets: []string{fmt.Sprintf("%s:%d", vm.IP, metricsPort)},
				Labels:  labels,
			})
		}

		if targets == nil {
			targets = []prometheusTarget{} // return [] not null
		}
		return &PrometheusTargetsOutput{Body: targets}, nil
	})
}

// --- Snapshot routes ---

type snapshotResponse struct {
	ID        string `json:"id"`
	VMID      string `json:"vm_id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func snapshotToResponse(s *domain.Snapshot) snapshotResponse {
	return snapshotResponse{
		ID:        s.ID,
		VMID:      s.VMID,
		Name:      s.Name,
		CreatedAt: s.CreatedAt.Format(timeFormatJSON),
	}
}

func registerSnapshotRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-snapshot",
		Method:        http.MethodPost,
		Path:          "/v1/vms/{id}/snapshots",
		Summary:       "Create a snapshot of a stopped VM",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Snapshots"},
	}, func(ctx context.Context, input *struct {
		ID   string `path:"id"`
		Body struct {
			Name string `json:"name" minLength:"1"`
		}
	}) (*struct{ Body snapshotResponse }, error) {
		snap, err := svc.CreateSnapshot(ctx, input.ID, input.Body.Name)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &struct{ Body snapshotResponse }{Body: snapshotToResponse(snap)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-snapshots",
		Method:      http.MethodGet,
		Path:        "/v1/vms/{id}/snapshots",
		Summary:     "List VM snapshots",
		Tags:        []string{"Snapshots"},
	}, func(ctx context.Context, input *struct {
		ID string `path:"id"`
	}) (*struct{ Body []snapshotResponse }, error) {
		snaps, err := svc.ListSnapshots(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		resp := make([]snapshotResponse, len(snaps))
		for i, s := range snaps {
			resp[i] = snapshotToResponse(s)
		}
		return &struct{ Body []snapshotResponse }{Body: resp}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-snapshot",
		Method:        http.MethodDelete,
		Path:          "/v1/vms/{id}/snapshots/{snap}",
		Summary:       "Delete a snapshot",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Snapshots"},
	}, func(ctx context.Context, input *struct {
		ID   string `path:"id"`
		Snap string `path:"snap"`
	}) (*struct{}, error) {
		if err := svc.DeleteSnapshot(ctx, input.ID, input.Snap); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "restore-snapshot",
		Method:      http.MethodPost,
		Path:        "/v1/vms/{id}/snapshots/{snap}/restore",
		Summary:     "Restore a VM to a snapshot",
		Tags:        []string{"Snapshots"},
	}, func(ctx context.Context, input *struct {
		ID   string `path:"id"`
		Snap string `path:"snap"`
	}) (*struct{}, error) {
		if err := svc.RestoreSnapshot(ctx, input.ID, input.Snap); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "clone-snapshot",
		Method:        http.MethodPost,
		Path:          "/v1/vms/{id}/snapshots/{snap}/clone",
		Summary:       "Clone a VM from a snapshot",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Snapshots"},
	}, func(ctx context.Context, input *struct {
		ID   string `path:"id"`
		Snap string `path:"snap"`
		Body struct {
			Name string `json:"name" minLength:"1"`
		}
	}) (*struct{ Body vmResponse }, error) {
		vm, err := svc.CloneSnapshot(ctx, input.ID, input.Snap, input.Body.Name)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &struct{ Body vmResponse }{Body: vmToResponse(svc, vm)}, nil
	})
}

// createVMFromInput creates the VM a create body describes.
func createVMFromInput(ctx context.Context, svc *app.VMService, input *CreateVMInput) (*domain.VM, error) {
	var dnsCfg *domain.DNSConfig
	if input.Body.DNS != nil {
		dnsCfg = &domain.DNSConfig{
			Servers: input.Body.DNS.Servers,
			Search:  input.Body.DNS.Search,
		}
	}

	var rootSize int64
	if input.Body.RootSize != "" {
		sz, err := bytesize.Parse(input.Body.RootSize)
		if err != nil {
			return nil, huma.NewError(http.StatusBadRequest, err.Error())
		}
		rootSize = int64(sz)
	}
	secretFiles, err := toSecretFiles(input.Body.SecretFiles)
	if err != nil {
		return nil, mapDomainError(err)
	}

	// 0 means "not given" for both fields, so a create can't set
	// memory_mib: 0 against a non-zero memory_gib.
	var memMiBIn, memGiBIn *int
	if input.Body.MemoryMiB != 0 {
		memMiBIn = &input.Body.MemoryMiB
	}
	if input.Body.MemoryGiB != 0 {
		memGiBIn = &input.Body.MemoryGiB
	}
	resolved, err := domain.ResolveMemoryMiB(memMiBIn, memGiBIn)
	if err != nil {
		domain.WipeSecretFiles(secretFiles)
		return nil, huma.NewError(http.StatusBadRequest, err.Error())
	}
	memoryMiB := 0
	if resolved != nil {
		memoryMiB = *resolved
	}
	deviceClasses, err := app.NormalizeVMDeviceClasses(input.Body.DeviceClasses)
	if err != nil {
		domain.WipeSecretFiles(secretFiles)
		return nil, mapDomainError(err)
	}

	return svc.CreateVM(ctx, domain.CreateVMParams{
		DeviceClasses:    deviceClasses,
		Owner:            input.Body.Owner,
		Name:             input.Body.Name,
		Tags:             input.Body.Tags,
		Labels:           input.Body.Labels,
		ProjectID:        input.Body.ProjectID,
		Endpoints:        input.Body.Endpoints,
		User:             input.Body.User,
		AdditionalGIDs:   input.Body.AdditionalGIDs,
		AllowRoot:        input.Body.AllowRoot,
		AllowRootReason:  input.Body.AllowRootReason,
		Image:            input.Body.Image,
		Runtime:          input.Body.Runtime,
		NetworkID:        input.Body.NetworkID,
		DNSConfig:        dnsCfg,
		RootSize:         rootSize,
		Cores:            input.Body.Cores,
		MemoryMiB:        memoryMiB,
		IdleTimeoutSec:   input.Body.IdleTimeoutSec,
		StoppedTTLSec:    input.Body.StoppedTTLSec,
		StopGraceSec:     input.Body.StopGraceSec,
		RunsAs:           input.Body.RunsAs,
		MaxDurationSec:   input.Body.MaxDurationSec,
		RestartPolicy:    domain.RestartPolicy(input.Body.RestartPolicy),
		RestartStrategy:  domain.RestartStrategy(input.Body.RestartStrategy),
		RestartMaxTries:  input.Body.RestartMaxTries,
		HealthCheck:      input.Body.HealthCheck,
		Shell:            input.Body.Shell,
		Init:             input.Body.Init,
		NestedContainers: input.Body.NestedContainers,
		TemplateName:     input.Body.Template,
		Env:              input.Body.Env,
		Shares:           input.Body.Shares,
		Principal:        input.Body.Principal,
		RemoteDevices:    toRemoteDeviceSelectors(input.Body.RemoteDevices),

		SecretFiles:          secretFiles,
		SecretFilesOnRestart: domain.SecretsOnRestart(input.Body.SecretFilesOn),
	})
}
