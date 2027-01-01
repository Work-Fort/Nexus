// SPDX-License-Identifier: Apache-2.0

// Package servicecalls lists the HTTP routes Nexus serves and, for each route
// another WorkFort service calls, the Proto types of its bodies (Proto's
// docs/service-calls.md). A test reads every route registered in
// internal/infra/httpapi and scheduler/internal/infra/httpapi and fails when
// one is in none of the lists below, so a new route served to another service
// can't ship without a type.
package servicecalls

import "strings"

// Writer says how Nexus writes a route's answer.
type Writer string

const (
	// WriterWire: the generated type, encoded with Proto's wire helpers.
	WriterWire Writer = "wire"
	// WriterHandBuilt: a hand-written struct with the same keys. It moves to
	// the generated type once the callers read with it (the reader adopts
	// first).
	WriterHandBuilt Writer = "hand-built"
	// WriterNone: no body (204, or no answer to type).
	WriterNone Writer = ""
)

// Route is a route another service calls, with its Proto types.
type Route struct {
	// Callers are the services that call it.
	Callers []string
	// Request is the full name of the request body's message; empty when
	// the route takes no body. Nexus decodes it with the generated type.
	Request string
	// Response is the full name of the answer's message; empty for none.
	Response string
	// ResponseArray: the answer is a bare JSON array of Response.
	ResponseArray bool
	// Writer is how the answer is written today.
	Writer Writer
}

const (
	flow  = "flow"
	hive  = "hive"
	pylon = "pylon"
	scope = "scope"
	// nexus is another Nexus node of the cluster (peer-only routes).
	nexus = "nexus"
)

// Typed lists the routes other services call, keyed "METHOD /path" as
// registered.
var Typed = map[string]Route{
	// VMs (Flow and Hive).
	"POST /v1/vms":                               {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.CreateVmRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"GET /v1/vms":                                {Callers: []string{flow, hive}, Response: "workfort.nexus.v1.Vm", ResponseArray: true, Writer: WriterHandBuilt},
	"GET /v1/vms/{id}":                           {Callers: []string{flow, hive}, Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"DELETE /v1/vms/{id}":                        {Callers: []string{flow, hive}},
	"POST /v1/vms/{id}/start":                    {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.StartVmRequest"},
	"POST /v1/vms/{id}/stop":                     {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.StopVmRequest"},
	"PUT /v1/vms/{id}/owner":                     {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.SetVmOwnerRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/exec":                     {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.ExecVmRequest", Response: "workfort.nexus.v1.ExecVmResponse", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/exec-tokens":              {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.CreateExecTokenRequest", Response: "workfort.nexus.v1.ExecTokenGrant", Writer: WriterHandBuilt},
	"DELETE /v1/vms/{id}/exec-tokens":            {Callers: []string{flow, hive}},
	"DELETE /v1/vms/{id}/exec-tokens/{token_id}": {Callers: []string{flow, hive}},
	"PUT /v1/vms/{id}/image":                     {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.SetVmImageRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"PATCH /v1/vms/{id}/env":                     {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.PatchVmEnvRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"PATCH /v1/vms/{id}/shares":                  {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.PatchVmSharesRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/heartbeat":                {Callers: []string{flow}, Response: "workfort.nexus.v1.VmHeartbeat", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/hold":                     {Callers: []string{flow}, Request: "workfort.nexus.v1.HoldVmRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/interrupt":                {Callers: []string{flow}, Request: "workfort.nexus.v1.HoldVmRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"DELETE /v1/vms/{id}/hold":                   {Callers: []string{flow}, Request: "workfort.nexus.v1.ReleaseVmRequest", Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/pause":                    {Callers: []string{flow}, Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"POST /v1/vms/{id}/resume":                   {Callers: []string{flow}, Response: "workfort.nexus.v1.Vm", Writer: WriterHandBuilt},
	"GET /v1/vms/events":                         {Callers: []string{flow}, Response: "workfort.nexus.v1.VmEvent", Writer: WriterWire},
	"POST /v1/drives":                            {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.CreateDriveRequest", Response: "workfort.nexus.v1.Drive", Writer: WriterHandBuilt},
	"GET /v1/drives":                             {Callers: []string{flow, hive}, Response: "workfort.nexus.v1.Drive", ResponseArray: true, Writer: WriterHandBuilt},
	"GET /v1/drives/{id}":                        {Callers: []string{flow, hive}, Response: "workfort.nexus.v1.Drive", Writer: WriterHandBuilt},
	"DELETE /v1/drives/{id}":                     {Callers: []string{flow, hive}},
	// Host-local drive credentials (drive_credential_api.proto).
	"POST /v1/drives/{drive_id}/credential":        {Callers: []string{hive}, Request: "workfort.nexus.v1.EnrollDriveCredentialRequest", Response: "workfort.nexus.v1.EnrollDriveCredentialResponse", Writer: WriterHandBuilt},
	"GET /v1/drives/{drive_id}/credential":         {Callers: []string{hive}, Response: "workfort.nexus.v1.GetDriveCredentialStatusResponse", Writer: WriterHandBuilt},
	"POST /v1/drives/{drive_id}/credential/retire": {Callers: []string{hive}, Request: "workfort.nexus.v1.RetireDriveCredentialRequest", Response: "workfort.nexus.v1.RetireDriveCredentialResponse", Writer: WriterHandBuilt},
	// Keyed creates and conditional cleanup (keyed_create_api.proto).
	"POST /v1/keyed/drives":                               {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.CreateDriveRequest", Response: "workfort.nexus.v1.CreateDriveResponse", Writer: WriterHandBuilt},
	"POST /v1/keyed/vms":                                  {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.CreateVmRequest", Response: "workfort.nexus.v1.CreateVmResponse", Writer: WriterHandBuilt},
	"POST /v1/keyed/drives/{drive_id}/conditional-delete": {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.ConditionalDeleteDriveRequest", Response: "workfort.nexus.v1.ConditionalDeleteDriveResponse", Writer: WriterHandBuilt},
	"POST /v1/keyed/vms/{vm_id}/conditional-delete":       {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.ConditionalDeleteVmRequest", Response: "workfort.nexus.v1.ConditionalDeleteVmResponse", Writer: WriterHandBuilt},
	"POST /v1/drives/clone":                               {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.CloneDriveRequest", Response: "workfort.nexus.v1.Drive", Writer: WriterHandBuilt},
	"POST /v1/drives/{id}/attach":                         {Callers: []string{flow, hive}, Request: "workfort.nexus.v1.AttachDriveRequest", Response: "workfort.nexus.v1.VmOperationStatus", Writer: WriterHandBuilt},
	"POST /v1/drives/{id}/detach":                         {Callers: []string{flow, hive}, Response: "workfort.nexus.v1.VmOperationStatus", Writer: WriterHandBuilt},
	// Scheduler (Flow and Hive).
	"GET /v1/images": {Callers: []string{hive}, Response: "workfort.nexus.v1.ListImagesResponse", Writer: WriterHandBuilt},
	"GET /v1/peers":  {Callers: []string{hive}, Response: "workfort.nexus.v1.ListPeersResponse", Writer: WriterHandBuilt},
	// Jobs (Flow). The answer is today's hand-built job document; Flow reads
	// it by hand (#nexus#1899). A test decodes it into workfort.nexus.v1.Job.
	"POST /v1/jobs":             {Callers: []string{flow}, Request: "workfort.nexus.v1.SubmitJobRequest", Response: "workfort.nexus.v1.Job", Writer: WriterHandBuilt},
	"GET /v1/jobs/{id}":         {Callers: []string{flow}, Response: "workfort.nexus.v1.Job", Writer: WriterHandBuilt},
	"POST /v1/jobs/{id}/cancel": {Callers: []string{flow}, Response: "workfort.nexus.v1.Job", Writer: WriterHandBuilt},
	// what was recorded about each execution of a job; a head reads its members' too
	"GET /v1/jobs/{id}/execution-attempts": {Callers: []string{flow, nexus}, Response: "workfort.nexus.v1.ListJobExecutionAttemptsResponse", Writer: WriterWire},
	// Delegated job reads (Flow, delegated_job_read.proto): the bodies are decoded with the
	// generated types; the answers are the direct routes' (the log is text/plain, the artifact
	// link answers 503 until a signed-link backend exists).
	"POST /v1/delegated/jobs/{id}/read":     {Callers: []string{flow}, Request: "workfort.nexus.v1.DelegatedJobReadRequest", Response: "workfort.nexus.v1.Job", Writer: WriterHandBuilt},
	"POST /v1/delegated/jobs/{id}/log":      {Callers: []string{flow}, Request: "workfort.nexus.v1.DelegatedJobLogRequest", Writer: WriterNone},
	"POST /v1/delegated/jobs/{id}/artifact": {Callers: []string{flow}, Request: "workfort.nexus.v1.DelegatedJobArtifactLinkRequest", Response: "workfort.nexus.v1.DelegatedJobArtifactLinkResponse", Writer: WriterWire},
	"POST /v1/admin/webhooks/{id}/replay":   {Callers: []string{flow}, Response: "workfort.nexus.v1.ReplayWebhookResponse", Writer: WriterHandBuilt},
	"GET /ui/health":                        {Callers: []string{pylon, scope}, Response: "workfort.common.v1.ServiceManifest", Writer: WriterWire},
	"GET /v1/storage/usage":                 {Callers: []string{scope}, Response: "workfort.common.v1.StorageUsage", Writer: WriterWire},
	"GET /v1/commands":                      {Callers: []string{scope}, Response: "workfort.common.v1.SlashCommandManifest", Writer: WriterWire},
	"GET /v1/commands/cluster":              {Callers: []string{scope}, Response: "workfort.common.v1.SlashCommandAnswer", Writer: WriterWire},
	"GET /v1/commands/completions/jobs":     {Callers: []string{scope}, Response: "workfort.common.v1.SlashCommandCompletionsResponse", Writer: WriterWire},
	"GET /v1/commands/completions/vms":      {Callers: []string{scope}, Response: "workfort.common.v1.SlashCommandCompletionsResponse", Writer: WriterWire},
	// Remote devices (Scope's "Lend to…"). The handlers decode and encode the
	// generated types themselves (plain mux routes, not huma operations).
	"GET /v1/remote-devices":               {Callers: []string{scope}, Response: "workfort.nexus.v1.RemoteDeviceList", Writer: WriterWire},
	"POST /v1/remote-devices/{id}/lease":   {Callers: []string{scope}, Request: "workfort.nexus.v1.LeaseRemoteDeviceRequest", Response: "workfort.nexus.v1.RemoteDeviceLease", Writer: WriterWire},
	"PATCH /v1/remote-devices/{id}/lease":  {Callers: []string{scope}, Request: "workfort.nexus.v1.ExtendRemoteDeviceLeaseRequest", Response: "workfort.nexus.v1.RemoteDeviceLease", Writer: WriterWire},
	"DELETE /v1/remote-devices/{id}/lease": {Callers: []string{scope}},

	"GET /v1/remote-devices/{id}/session-grants": {Callers: []string{scope}, Response: "workfort.nexus.v1.RemoteDeviceSessionGrants", Writer: WriterWire},
	"PUT /v1/remote-devices/{id}/session-grants": {Callers: []string{scope}, Request: "workfort.nexus.v1.PutRemoteDeviceSessionGrantsRequest", Response: "workfort.nexus.v1.RemoteDeviceSessionGrants", Writer: WriterWire},
	// Peer-only remote device routes between cluster nodes (ProtoJSON via
	// Proto's wire helpers).
	// Isolated placement v2 (head to member, single-authority static head).
	"POST /v1/cluster/placements/v2/isolated":                  {Callers: []string{nexus}, Request: "workfort.nexus.v1.AdmitIsolatedPlacementRequest", Response: "workfort.nexus.v1.AdmitIsolatedPlacementResponse", Writer: WriterWire},
	"POST /v1/cluster/placements/v2/isolated/resolve-or-fence": {Callers: []string{nexus}, Request: "workfort.nexus.v1.ResolveOrFenceIsolatedAttemptRequest", Response: "workfort.nexus.v1.ResolveOrFenceIsolatedAttemptResponse", Writer: WriterWire},
	"POST /v1/cluster/placements/v2/isolated/cancel":           {Callers: []string{nexus}, Request: "workfort.nexus.v1.CancelIsolatedPlacementRequest", Response: "workfort.nexus.v1.CancelIsolatedPlacementResponse", Writer: WriterWire},
	"GET /v1/cluster/placements/v2/isolated/capabilities":      {Callers: []string{nexus}, Response: "workfort.nexus.v1.ListIsolatedCapabilitiesResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/query":                       {Callers: []string{nexus}, Request: "workfort.nexus.v1.QueryLocalRemoteDevicesRequest", Response: "workfort.nexus.v1.QueryLocalRemoteDevicesResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/{id}/lease":                  {Callers: []string{nexus}, Request: "workfort.nexus.v1.PeerLeaseRemoteDeviceRequest", Response: "workfort.nexus.v1.RemoteDeviceLease", Writer: WriterWire},
	"POST /v1/peer/remote-devices/{id}/attach":                 {Callers: []string{nexus}, Request: "workfort.nexus.v1.PeerAttachRemoteDeviceRequest", Response: "workfort.nexus.v1.PeerAttachRemoteDeviceResponse", Writer: WriterWire},
	"PATCH /v1/peer/remote-devices/{id}/lease":                 {Callers: []string{nexus}, Request: "workfort.nexus.v1.PeerExtendRemoteDeviceLeaseRequest", Response: "workfort.nexus.v1.RemoteDeviceLease", Writer: WriterWire},
	"DELETE /v1/peer/remote-devices/{id}/lease":                {Callers: []string{nexus}, Request: "workfort.nexus.v1.PeerUnleaseRemoteDeviceRequest"},
	"POST /v1/peer/remote-devices/{id}/session-grants/query":   {Callers: []string{nexus}, Request: "workfort.nexus.v1.PeerGetRemoteDeviceSessionGrantsRequest", Response: "workfort.nexus.v1.RemoteDeviceSessionGrants", Writer: WriterWire},
	"PUT /v1/peer/remote-devices/{id}/session-grants":          {Callers: []string{nexus}, Request: "workfort.nexus.v1.PeerPutRemoteDeviceSessionGrantsRequest", Response: "workfort.nexus.v1.RemoteDeviceSessionGrants", Writer: WriterWire},
	// Leader-side replicated remote-device ownership (owner node -> Raft leader).
	"POST /v1/peer/remote-devices/ownership/claim":            {Callers: []string{nexus}, Request: "workfort.nexus.v1.ClaimRemoteDeviceOwnershipRequest", Response: "workfort.nexus.v1.ClaimRemoteDeviceOwnershipResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/ownership/renew":            {Callers: []string{nexus}, Request: "workfort.nexus.v1.RenewRemoteDeviceOwnershipRequest", Response: "workfort.nexus.v1.RenewRemoteDeviceOwnershipResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/ownership/release":          {Callers: []string{nexus}, Request: "workfort.nexus.v1.ReleaseRemoteDeviceOwnershipRequest", Response: "workfort.nexus.v1.ReleaseRemoteDeviceOwnershipResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/ownership/lease-projection": {Callers: []string{nexus}, Request: "workfort.nexus.v1.SyncRemoteDeviceLeaseProjectionRequest", Response: "workfort.nexus.v1.SyncRemoteDeviceLeaseProjectionResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/ownership/coverage":         {Callers: []string{nexus}, Request: "workfort.nexus.v1.RecordRemoteDeviceCoverageRequest", Response: "workfort.nexus.v1.RecordRemoteDeviceCoverageResponse", Writer: WriterWire},
	// Cross-node lease bridges (device node <-> VM host).
	"POST /v1/peer/remote-devices/resolve-vm":                {Callers: []string{nexus}, Request: "workfort.nexus.v1.ResolveRemoteDevicePeerVmRequest", Response: "workfort.nexus.v1.ResolveRemoteDevicePeerVmResponse", Writer: WriterWire},
	"POST /v1/peer/remote-devices/bridges":                   {Callers: []string{nexus}, Request: "workfort.nexus.v1.CreateRemoteDevicePeerBridgeRequest", Response: "workfort.nexus.v1.CreateRemoteDevicePeerBridgeResponse", Writer: WriterWire},
	"PATCH /v1/peer/remote-devices/bridges/{lease_id}":       {Callers: []string{nexus}, Request: "workfort.nexus.v1.UpdateRemoteDevicePeerBridgeRequest", Response: "workfort.nexus.v1.UpdateRemoteDevicePeerBridgeResponse", Writer: WriterWire},
	"DELETE /v1/peer/remote-devices/bridges/{lease_id}":      {Callers: []string{nexus}, Request: "workfort.nexus.v1.DeleteRemoteDevicePeerBridgeRequest"},
	"POST /v1/peer/remote-devices/leases/{lease_id}/confirm": {Callers: []string{nexus}, Request: "workfort.nexus.v1.ConfirmRemoteDevicePeerLeaseRequest", Response: "workfort.nexus.v1.ConfirmRemoteDevicePeerLeaseResponse", Writer: WriterWire},
	"DELETE /v1/peer/remote-devices/leases/{lease_id}":       {Callers: []string{nexus}, Request: "workfort.nexus.v1.NotifyRemoteDevicePeerLeaseEndedRequest"},
	// Shared policy editor (workfort.policy.v1). The handlers decode and encode
	// the generated types with Proto's wire helpers.
	"GET /v1/policy/shared":                      {Callers: []string{scope}, Response: "workfort.policy.v1.GetPolicyResponse", Writer: WriterWire},
	"PUT /v1/policy/shared":                      {Callers: []string{scope}, Request: "workfort.policy.v1.ReplacePolicyRequest", Response: "workfort.policy.v1.ReplacePolicyResponse", Writer: WriterWire},
	"POST /v1/policy/shared/validate":            {Callers: []string{scope}, Request: "workfort.policy.v1.ValidatePolicyRequest", Response: "workfort.policy.v1.ValidatePolicyResponse", Writer: WriterWire},
	"POST /v1/policy/shared/eval":                {Callers: []string{scope}, Request: "workfort.policy.v1.EvalPolicyRequest", Response: "workfort.policy.v1.EvalPolicyResponse", Writer: WriterWire},
	"GET /v1/policy/shared/capabilities":         {Callers: []string{scope}, Response: "workfort.policy.v1.ListCapabilitiesResponse", Writer: WriterWire},
	"GET /v1/policy/shared/revisions":            {Callers: []string{scope}, Response: "workfort.policy.v1.ListPolicyRevisionsResponse", Writer: WriterWire},
	"GET /v1/policy/shared/revisions/{revision}": {Callers: []string{scope}, Response: "workfort.policy.v1.GetPolicyRevisionResponse", Writer: WriterWire},
	"POST /v1/policy/shared/rollback":            {Callers: []string{scope}, Request: "workfort.policy.v1.RollbackPolicyRequest", Response: "workfort.policy.v1.RollbackPolicyResponse", Writer: WriterWire},
}

// Gaps are routes other services call that have no Proto type yet, with the
// item that adds it. Remove an entry when its type lands and the route moves
// to Typed.
var Gaps = map[string]string{}

// Reasons a route needs no Proto type.
const (
	uiCLI        = "used only by the web UI, the CLI or the desktop app"
	nodeToNode   = "between nodes of one Nexus cluster (the same service)"
	notJSON      = "not a JSON body: log text, files, archives, terminal or exec streams, UI assets"
	mount        = "a prefix mount; the routes behind it are listed one by one"
	probe        = "a health probe for load balancers and monitoring"
	externalTool = "read by a tool outside WorkFort (Prometheus service discovery)"
	previewProxy = "a VM's own content, proxied for browsers"
	dispatch     = "dispatches to routes ServeMux cannot register side by side; the routes behind it are listed one by one"
)

// ClientOnly are the routes no other WorkFort service calls, with the reason.
var ClientOnly = map[string]string{
	"PATCH /v1/peer/remote-devices/{first}/{second}":       dispatch,
	"DELETE /v1/peer/remote-devices/{first}/{second}":      dispatch,
	"GET /v1/peer/remote-devices/leases/{lease_id}/stream": notJSON,
	// a viewer's browser follows the signed link that POST /v1/delegated/jobs/{id}/artifact gave
	"GET /v1/artifact-links/{token}":                notJSON,
	"DELETE /v1/admin/keys/{id}":                    uiCLI,
	"POST /v1/drives/{drive_id}/credential/protect": uiCLI,
	"DELETE /v1/admin/webhooks/{id}":                uiCLI,
	"DELETE /v1/bundles/{name}":                     uiCLI,
	"DELETE /v1/config/builds/profiles/{name}":      uiCLI,
	"DELETE /v1/config/engines/{name}":              uiCLI,
	"DELETE /v1/config/tools/{name}":                uiCLI,
	"DELETE /v1/devices/{id}":                       uiCLI,
	"DELETE /v1/drive-snapshot-schedules/{id}":      uiCLI,
	"DELETE /v1/drive-snapshots/{id}":               uiCLI,
	"DELETE /v1/engine-states/{name}":               uiCLI,
	"DELETE /v1/networks/{id}":                      uiCLI,
	"DELETE /v1/queue/reservation":                  uiCLI,
	"DELETE /v1/states/{name}":                      uiCLI,
	"DELETE /v1/templates/{ref}":                    uiCLI,
	"DELETE /v1/vms/{id}/snapshots/{snap}":          uiCLI,
	"GET /v1/admin/keys":                            uiCLI,
	"GET /v1/admin/policy":                          uiCLI,
	"GET /v1/admin/policy/revisions":                uiCLI,
	"GET /v1/admin/policy/revisions/{revision}":     uiCLI,
	"GET /v1/admin/webhooks":                        uiCLI,
	"GET /v1/admin/webhooks/{id}":                   uiCLI,
	"GET /v1/admin/webhooks/{id}/deliveries":        uiCLI,
	"GET /v1/auth/me":                               uiCLI,
	"GET /v1/build-groups/{id}":                     uiCLI,
	"GET /v1/bundles":                               uiCLI,
	"GET /v1/bundles/{name}":                        uiCLI,
	"GET /v1/changes":                               uiCLI,
	"GET /v1/claims":                                uiCLI,
	"GET /v1/cluster/consensus":                     uiCLI,
	"GET /v1/cluster/links":                         uiCLI,
	"GET /v1/cluster/state":                         uiCLI,
	"GET /v1/config":                                uiCLI,
	"GET /v1/config/baseline":                       uiCLI,
	"GET /v1/config/builds":                         uiCLI,
	"GET /v1/config/builds/profiles":                uiCLI,
	"GET /v1/config/builds/profiles/{name}":         uiCLI,
	"GET /v1/config/cloud_pools":                    uiCLI,
	"GET /v1/config/cluster":                        uiCLI,
	"GET /v1/config/cluster-links":                  uiCLI,
	"GET /v1/config/engines":                        uiCLI,
	"GET /v1/config/exec":                           uiCLI,
	"GET /v1/config/gpu-clocks":                     uiCLI,
	"GET /v1/config/listen":                         uiCLI,
	"GET /v1/config/memory":                         uiCLI,
	"GET /v1/config/peers":                          uiCLI,
	"GET /v1/config/tools":                          uiCLI,
	"GET /v1/devices":                               uiCLI,
	"GET /v1/devices/{id}":                          uiCLI,
	"GET /v1/disk":                                  uiCLI,
	"GET /v1/drive-snapshot-schedules":              uiCLI,
	"GET /v1/drive-snapshot-schedules/{id}":         uiCLI,
	"GET /v1/drive-snapshots":                       uiCLI,
	"GET /v1/drive-snapshots/{id}":                  uiCLI,
	"GET /v1/engine-states":                         uiCLI,
	"GET /v1/engine-states/{name}":                  uiCLI,
	"GET /v1/host-shares":                           uiCLI,
	"GET /v1/images/tasks":                          uiCLI,
	"GET /v1/images/tasks/{id}":                     uiCLI,
	"GET /v1/job-format":                            uiCLI,
	"GET /v1/jobs":                                  uiCLI,
	"GET /v1/jobs/{id}/artifacts":                   uiCLI,
	"GET /v1/jobs/{id}/files":                       uiCLI,
	"GET /v1/jobs/{id}/render":                      uiCLI,
	"GET /v1/networks":                              uiCLI,
	"GET /v1/networks/{id}":                         uiCLI,
	"GET /v1/node/publish":                          uiCLI,
	"GET /v1/node/status":                           uiCLI,
	"GET /v1/node/telemetry":                        uiCLI,
	"GET /v1/queue":                                 uiCLI,
	"GET /v1/queue/order":                           uiCLI,
	"GET /v1/queue/reservation":                     uiCLI,
	"GET /v1/rdma/ports":                            uiCLI,
	"GET /v1/resources":                             uiCLI,
	"GET /v1/state/changes":                         uiCLI,
	"GET /v1/states":                                uiCLI,
	"GET /v1/states/{name}":                         uiCLI,
	"GET /v1/storage/nfs":                           uiCLI,
	"GET /v1/templates":                             uiCLI,
	"GET /v1/templates/{ref}":                       uiCLI,
	"GET /v1/usage":                                 uiCLI,
	"GET /v1/usage/intervals":                       uiCLI,
	"GET /v1/vms/{id}/snapshots":                    uiCLI,
	"GET /v1/vpn/status":                            uiCLI,
	"PATCH /v1/drive-snapshot-schedules/{id}":       uiCLI,
	"PATCH /v1/drive-snapshots/{id}":                uiCLI,
	"PATCH /v1/vms/{id}":                            uiCLI,
	"POST /v1/admin/keys":                           uiCLI,
	"POST /v1/admin/keys/register":                  uiCLI,
	"POST /v1/admin/policy/rollback":                uiCLI,
	"POST /v1/admin/reload":                         uiCLI,
	"POST /v1/admin/webhooks":                       uiCLI,
	"POST /v1/artifacts/oci/pull":                   uiCLI,
	"POST /v1/artifacts/oci/push":                   uiCLI,
	"POST /v1/build-groups/plan":                    uiCLI,
	"POST /v1/bundles/{name}/sync":                  uiCLI,
	"POST /v1/claims":                               uiCLI,
	"POST /v1/cluster/schedule-preview":             uiCLI,
	"POST /v1/config/import":                        uiCLI,
	"POST /v1/daemon/restart":                       uiCLI,
	"POST /v1/daemon/stop":                          uiCLI,
	"POST /v1/devices":                              uiCLI,
	"POST /v1/devices/{id}/attach":                  uiCLI,
	"POST /v1/devices/{id}/detach":                  uiCLI,
	"POST /v1/disk/scan":                            uiCLI,
	"POST /v1/drive-snapshot-schedules":             uiCLI,
	"POST /v1/drive-snapshots":                      uiCLI,
	"POST /v1/drive-snapshots/{id}/restore":         uiCLI,
	"POST /v1/drive-snapshots/{id}/rollback":        uiCLI,
	"POST /v1/drives/{id}/resize":                   uiCLI,
	"POST /v1/drives/{id}/stage-hot":                uiCLI,
	"POST /v1/engine-states/{name}/resolve":         uiCLI,
	"POST /v1/engine-states/{name}/verify":          uiCLI,
	"POST /v1/images/pull":                          uiCLI,
	"POST /v1/images/sync":                          uiCLI,
	"POST /v1/jobs/render":                          uiCLI,
	"POST /v1/jobs/validate":                        uiCLI,
	"POST /v1/jobs/{id}/move":                       uiCLI,
	"POST /v1/jobs/{id}/pause":                      uiCLI,
	"POST /v1/jobs/{id}/requeue":                    uiCLI,
	"POST /v1/jobs/{id}/resume":                     uiCLI,
	"POST /v1/network/reset":                        uiCLI,
	"POST /v1/networks":                             uiCLI,
	"POST /v1/node/cordon":                          uiCLI,
	"PUT /v1/node/publish":                          uiCLI,
	"POST /v1/node/drain":                           uiCLI,
	"POST /v1/node/evacuate":                        uiCLI,
	"POST /v1/node/lend":                            uiCLI,
	"POST /v1/node/link-mode":                       uiCLI,
	"POST /v1/node/reclaim":                         uiCLI,
	"POST /v1/node/reconcile":                       uiCLI,
	"POST /v1/node/taints":                          uiCLI,
	"POST /v1/notify/test":                          uiCLI,
	"POST /v1/queue/pause":                          uiCLI,
	"POST /v1/queue/reservation":                    uiCLI,
	"POST /v1/queue/resume":                         uiCLI,
	"POST /v1/queue/unhalt":                         uiCLI,
	"POST /v1/state/apply":                          uiCLI,
	"POST /v1/state/default":                        uiCLI,
	"POST /v1/state/import":                         uiCLI,
	"POST /v1/storage/nfs/mount":                    uiCLI,
	"POST /v1/storage/nfs/unmount":                  uiCLI,
	"POST /v1/templates":                            uiCLI,
	"POST /v1/usage/backfill":                       uiCLI,
	"POST /v1/vms/{id}/migrate":                     uiCLI,
	"POST /v1/vms/{id}/snapshots":                   uiCLI,
	"POST /v1/vms/{id}/snapshots/{snap}/clone":      uiCLI,
	"POST /v1/vms/{id}/snapshots/{snap}/restore":    uiCLI,
	"POST /v1/vms/{id}/sync-shell":                  uiCLI,
	"PUT /v1/admin/policy":                          uiCLI,
	"PUT /v1/bundles/{name}":                        uiCLI,
	"PUT /v1/config/baseline":                       uiCLI,
	"PUT /v1/config/builds":                         uiCLI,
	"PUT /v1/config/builds/profiles/{name}":         uiCLI,
	"PUT /v1/config/cloud_pools":                    uiCLI,
	"PUT /v1/config/cluster":                        uiCLI,
	"PUT /v1/config/cluster-links":                  uiCLI,
	"PUT /v1/config/engines/{name}":                 uiCLI,
	"PUT /v1/config/exec":                           uiCLI,
	"PUT /v1/config/gpu-clocks":                     uiCLI,
	"PUT /v1/config/listen":                         uiCLI,
	"PUT /v1/config/memory":                         uiCLI,
	"PUT /v1/config/peers":                          uiCLI,
	"PUT /v1/config/tools/{name}":                   uiCLI,
	"PUT /v1/drives/{id}/owner":                     uiCLI,
	"PUT /v1/drives/{id}/pin-hot":                   uiCLI,
	"PUT /v1/drives/{id}/snapshot-space":            uiCLI,
	"PUT /v1/engine-states/{name}":                  uiCLI,
	"PUT /v1/jobs/{id}/priority":                    uiCLI,
	"PUT /v1/networks/{id}/policy":                  uiCLI,
	"PUT /v1/states/{name}":                         uiCLI,
	"PUT /v1/templates/{ref}":                       uiCLI,
	"PUT /v1/vms/{id}/env":                          uiCLI,
	"PUT /v1/vms/{id}/health-check":                 uiCLI,
	"PUT /v1/vms/{id}/resources":                    uiCLI,
	"PUT /v1/vms/{id}/restart-policy":               uiCLI,
	"PUT /v1/vms/{id}/shares":                       uiCLI,
	"PUT /v1/vms/{id}/tags":                         uiCLI,
	"/v1/cache/":                                    nodeToNode,
	"/v1/gossip/":                                   nodeToNode,
	"/v1/peers/{name}/{rest...}":                    nodeToNode,
	"/v1/raft/msg":                                  nodeToNode,
	"/v1/storage/receive":                           nodeToNode,
	"DELETE /v1/cluster/members/{id}":               nodeToNode,
	"DELETE /v1/rdma/gangs/{id}":                    nodeToNode,
	"DELETE /v1/tier/holds/{id}":                    nodeToNode,
	"DELETE /v1/tier/intakes/{id}":                  nodeToNode,
	"DELETE /v1/worker/leases/{id}":                 nodeToNode,
	"GET /v1/cluster/placed":                        nodeToNode,
	"GET /v1/tier/intakes/{id}":                     nodeToNode,
	"GET /v1/tier/manifest":                         nodeToNode,
	"GET /v1/tier/units":                            nodeToNode,
	"GET /v1/worker/leases/{id}":                    nodeToNode,
	"POST /v1/cluster/members":                      nodeToNode,
	"POST /v1/cluster/placed/{id}/cancel":           nodeToNode,
	"POST /v1/cluster/placements":                   nodeToNode,
	"POST /v1/cluster/sync":                         nodeToNode,
	"POST /v1/rdma/gangs":                           nodeToNode,
	"POST /v1/tier/holds":                           nodeToNode,
	"POST /v1/tier/holds/{id}/heartbeat":            nodeToNode,
	"POST /v1/tier/intakes":                         nodeToNode,
	"POST /v1/tier/sums":                            nodeToNode,
	"POST /v1/worker/leases":                        nodeToNode,
	"POST /v1/worker/leases/{id}/heartbeat":         nodeToNode,
	"GET /ui/":                                      notJSON,
	"GET /v1/images/export":                         notJSON,
	"GET /v1/jobs/{id}/artifacts/content":           notJSON,
	"GET /v1/jobs/{id}/engine-log":                  notJSON,
	"GET /v1/jobs/{id}/files/content":               notJSON,
	"GET /v1/jobs/{id}/steps/{step}/log":            notJSON,
	"GET /v1/node/logs":                             notJSON,
	"GET /v1/remote-devices/connect":                notJSON,
	"GET /v1/vms/{id}/console":                      notJSON,
	"GET /v1/vms/{id}/exec/stream":                  notJSON, // binary ExecStreamClientMessage and ExecStreamServerMessage
	"GET /v1/vms/{id}/logs":                         notJSON,
	"GET /v1/worker/leases/{id}/journal":            notJSON,
	"GET /{$}":                                      notJSON,
	"POST /v1/images/import":                        notJSON,
	"POST /v1/vms/import":                           notJSON,
	"POST /v1/vms/{id}/exec/stream":                 notJSON,
	"POST /v1/vms/{id}/export":                      notJSON,
	"/health":                                       mount,
	"/v1/devices":                                   mount,
	"/v1/devices/":                                  mount,
	"/v1/drive-snapshot-schedules":                  mount,
	"/v1/drive-snapshot-schedules/":                 mount,
	"/v1/drive-snapshots":                           mount,
	"/v1/drive-snapshots/":                          mount,
	"/v1/drives":                                    mount,
	"/v1/drives/":                                   mount,
	"/v1/network":                                   mount,
	"/v1/network/":                                  mount,
	"/v1/networks":                                  mount,
	"/v1/networks/":                                 mount,
	"/v1/node/publish":                              mount,
	"/v1/templates":                                 mount,
	"/v1/templates/":                                mount,
	"/v1/vms":                                       mount,
	"/v1/vms/":                                      mount,
	"/v1/keyed/":                                    mount,
	"/v1/vpn/":                                      mount,
	"GET /health":                                   probe,
	"GET /v1/health":                                probe,
	"GET /v1/health/leader":                         probe,
	"GET /v1/prometheus/targets":                    externalTool,
	"GET /v1/sd/prometheus":                         externalTool,
	"GET /v1/vms/{id}/endpoints/{name}/metrics":     notJSON + " (Prometheus metrics text, scraped by Prometheus)",

	"GET /v1/vms/{id}/endpoints/{name}/proxy":               previewProxy,
	"GET /v1/vms/{id}/endpoints/{name}/proxy/{path...}":     previewProxy,
	"POST /v1/vms/{id}/endpoints/{name}/proxy":              previewProxy,
	"POST /v1/vms/{id}/endpoints/{name}/proxy/{path...}":    previewProxy,
	"PUT /v1/vms/{id}/endpoints/{name}/proxy":               previewProxy,
	"PUT /v1/vms/{id}/endpoints/{name}/proxy/{path...}":     previewProxy,
	"PATCH /v1/vms/{id}/endpoints/{name}/proxy":             previewProxy,
	"PATCH /v1/vms/{id}/endpoints/{name}/proxy/{path...}":   previewProxy,
	"DELETE /v1/vms/{id}/endpoints/{name}/proxy":            previewProxy,
	"DELETE /v1/vms/{id}/endpoints/{name}/proxy/{path...}":  previewProxy,
	"OPTIONS /v1/vms/{id}/endpoints/{name}/proxy":           previewProxy,
	"OPTIONS /v1/vms/{id}/endpoints/{name}/proxy/{path...}": previewProxy,
}

// Lookup returns the typed route registered as method and path.
func Lookup(method, path string) (Route, bool) {
	r, ok := Typed[strings.ToUpper(method)+" "+path]
	return r, ok
}
