// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// DNSConfig holds per-VM DNS resolution settings.
type DNSConfig struct {
	Servers []string `json:"servers,omitempty"`
	Search  []string `json:"search,omitempty"`
}

// HealthCheck is a VM's optional health check. Set either HTTP or Command; zero
// values of the rest mean the server's defaults.
type HealthCheck struct {
	HTTP                *HTTPHealthCheck `json:"http,omitempty"`
	Command             []string         `json:"command,omitempty"`
	FailureExitCodes    []int            `json:"failure_exit_codes,omitempty"`
	IntervalSec         int              `json:"interval_sec,omitempty"`
	TimeoutSec          int              `json:"timeout_sec,omitempty"`
	StartPeriodSec      int              `json:"start_period_sec,omitempty"`
	FailureThreshold    int              `json:"failure_threshold,omitempty"`
	TimeoutThresholdSec int              `json:"timeout_threshold_sec,omitempty"`
	MaxRestarts         int              `json:"max_restarts,omitempty"`
	// ObserveOnly reports the VM's health without ever restarting it for it.
	ObserveOnly bool `json:"observe_only,omitempty"`
}

// HTTPHealthCheck is an HTTP GET to a VM's own address.
type HTTPHealthCheck struct {
	Port int    `json:"port"`
	Path string `json:"path,omitempty"`
}

// Health is the result of a VM's health check.
type Health struct {
	State         string  `json:"state,omitempty"` // starting, healthy, unhealthy or error; empty unless running
	Restarts      int     `json:"restarts"`
	GaveUp        bool    `json:"gave_up"`
	LastFailure   string  `json:"last_failure,omitempty"`
	LastFailureAt *string `json:"last_failure_at,omitempty"`
	LastError     string  `json:"last_error,omitempty"`
}

// VM represents a virtual machine returned by the API.
type VM struct {
	ID              string            `json:"id"`
	NodeID          string            `json:"node_id,omitempty"`
	Owner           string            `json:"owner,omitempty"`
	Name            string            `json:"name"`
	Tags            []string          `json:"tags"`
	State           string            `json:"state"`
	Image           string            `json:"image"`
	Runtime         string            `json:"runtime"`
	IP              string            `json:"ip,omitempty"`
	Gateway         string            `json:"gateway,omitempty"`
	NetworkID       string            `json:"network_id,omitempty"`
	DNS             *DNSConfig        `json:"dns,omitempty"`
	RootSize        *string           `json:"root_size,omitempty"`
	Cores           int               `json:"cores,omitempty"`
	MemoryMiB       int               `json:"memory_mib,omitempty"` // memory limit in MiB; absent from daemons before MiB limits
	MemoryGiB       int               `json:"memory_gib,omitempty"` // memory limit in GiB, rounded up
	IdleTimeoutSec  int               `json:"idle_timeout_sec,omitempty"`
	MaxDurationSec  int               `json:"max_duration_sec,omitempty"`
	StoppedTTLSec   int               `json:"stopped_ttl_sec,omitempty"`
	StopGraceSec    int               `json:"stop_grace_sec,omitempty"`
	RunsAs          string            `json:"runs_as,omitempty"`
	Draining        bool              `json:"draining,omitempty"`
	DrainDeadline   *string           `json:"drain_deadline,omitempty"`
	StopHold        bool              `json:"stop_hold"`         // stays stopped until started explicitly
	Held            bool              `json:"held"`              // nothing starts or resumes it until released
	HoldGeneration  int64             `json:"hold_generation"`   // incremented by each hold; a release names it
	HoldID          string            `json:"hold_id,omitempty"` // the caller's opaque id of the current hold
	HoldReason      string            `json:"hold_reason,omitempty"`
	HeldBy          string            `json:"held_by,omitempty"` // principal that set the current hold
	LastExitCode    *int              `json:"last_exit_code,omitempty"`
	ExitReason      string            `json:"exit_reason,omitempty"` // exited, crashed, oom_killed, runtime_lost or stopped
	ExitDetail      string            `json:"exit_detail,omitempty"` // diagnostic detail on ExitReason
	RestartPolicy   string            `json:"restart_policy"`
	RestartStrategy string            `json:"restart_strategy"`
	RestartMaxTries int               `json:"restart_max_tries,omitempty"`
	RestartTries    int               `json:"restart_tries,omitempty"`
	RestartGaveUp   bool              `json:"restart_gave_up,omitempty"`
	HealthCheck     *HealthCheck      `json:"health_check,omitempty"`
	Health          *Health           `json:"health,omitempty"`
	Shell           string            `json:"shell,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
	Shares          []string          `json:"shares,omitempty"`
	// ShareMounts says how each attached host share is mounted: its entry
	// from Shares, its path in the container and whether the VM can write to
	// it. Daemons before this field leave it empty.
	ShareMounts []ShareMount `json:"share_mounts,omitempty"`
	// Secrets are the secret files of the VM's current or next run, without
	// their content.
	Secrets []SecretInfo `json:"secrets,omitempty"`
	// Labels are the VM's labels, set at create, plus the labels Nexus sets:
	// nexus.secrets=missing when the VM was given secret files it no longer has.
	Labels map[string]string `json:"labels,omitempty"`
	// ProjectID is the Hive project the VM belongs to; Endpoints are the
	// network endpoints it declares.
	ProjectID        string       `json:"project_id,omitempty"`
	Endpoints        []VMEndpoint `json:"endpoints,omitempty"`
	User             string       `json:"user,omitempty"`
	AdditionalGIDs   []uint32     `json:"additional_gids,omitempty"`
	AllowRoot        bool         `json:"allow_root,omitempty"`
	AllowRootReason  string       `json:"allow_root_reason,omitempty"`
	Init             bool         `json:"init"`
	NestedContainers bool         `json:"nested_containers"`
	TemplateID       string       `json:"template_id,omitempty"`
	ScriptOverride   string       `json:"script_override,omitempty"`
	CreatedAt        string       `json:"created_at"`
	StartedAt        *string      `json:"started_at,omitempty"`
	StoppedAt        *string      `json:"stopped_at,omitempty"`
	// Hardware is the hardware the VM claims and holds; nil when it holds none.
	Hardware *VMHardware `json:"hardware,omitempty"`
}

// VMHardware is a VM's hardware: declared device classes, the devices they
// resolved to (only while running) and explicitly attached host devices. It
// never carries raw host paths.
type VMHardware struct {
	DeviceClasses []string           `json:"device_classes"`
	Resolved      []VMResolvedDevice `json:"resolved,omitempty"`
	Devices       []VMHardwareDevice `json:"devices,omitempty"`
}

// VMResolvedDevice is a device a running VM's classes resolved to.
type VMResolvedDevice struct {
	Class  string `json:"class"`
	Shared bool   `json:"shared"`
}

// VMHardwareDevice is an explicitly attached host device mapping.
type VMHardwareDevice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Class  string `json:"class"`
	Shared bool   `json:"shared"`
}

// CreateVMParams holds parameters for creating a VM.
type CreateVMParams struct {
	Owner            string            `json:"owner,omitempty"`
	Name             string            `json:"name"`
	Tags             []string          `json:"tags,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
	ProjectID        string            `json:"project_id,omitempty"`
	Endpoints        []VMEndpoint      `json:"endpoints,omitempty"`
	User             string            `json:"user,omitempty"`
	AdditionalGIDs   []uint32          `json:"additional_gids,omitempty"`
	AllowRoot        bool              `json:"allow_root,omitempty"`
	AllowRootReason  string            `json:"allow_root_reason,omitempty"`
	Image            string            `json:"image,omitempty"`
	Runtime          string            `json:"runtime,omitempty"`
	NetworkID        string            `json:"network_id,omitempty"`
	DNS              *DNSConfig        `json:"dns,omitempty"`
	RootSize         string            `json:"root_size,omitempty"`
	Cores            int               `json:"cores,omitempty"`
	MemoryMiB        int               `json:"memory_mib,omitempty"` // memory limit in MiB; give this or MemoryGiB
	MemoryGiB        int               `json:"memory_gib,omitempty"` // memory limit in whole GiB
	IdleTimeoutSec   int               `json:"idle_timeout_sec,omitempty"`
	MaxDurationSec   int               `json:"max_duration_sec,omitempty"`
	StoppedTTLSec    int               `json:"stopped_ttl_sec,omitempty"`
	StopGraceSec     int               `json:"stop_grace_sec,omitempty"`
	RunsAs           string            `json:"runs_as,omitempty"`
	RestartPolicy    string            `json:"restart_policy,omitempty"`
	RestartStrategy  string            `json:"restart_strategy,omitempty"`
	RestartMaxTries  int               `json:"restart_max_tries,omitempty"`
	HealthCheck      *HealthCheck      `json:"health_check,omitempty"`
	Shell            string            `json:"shell,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	Shares           []string          `json:"shares,omitempty"`
	Init             bool              `json:"init,omitempty"`
	NestedContainers bool              `json:"nested_containers,omitempty"`
	Template         string            `json:"template,omitempty"`
	// SecretFiles are delivered to the VM's first run at
	// /run/nexus/secrets/<name>, and held in the daemon's memory only.
	SecretFiles []SecretFile `json:"secret_files,omitempty"`
	// SecretFilesOnRestart is "drop" (default) or "keep".
	SecretFilesOnRestart string `json:"secret_files_on_restart,omitempty"`
	// DeviceClasses are the host hardware classes the VM claims: gpu, npu, rdma.
	DeviceClasses []string `json:"device_classes,omitempty"`
}

// SecretFile is a file for one run of a VM. Content is sent base64-encoded.
type SecretFile struct {
	Name    string `json:"name"`
	Content []byte `json:"content_b64"`
	Mode    uint32 `json:"mode,omitempty"` // permission bits; 0 = 0400
	UID     uint32 `json:"uid,omitempty"`
	GID     uint32 `json:"gid,omitempty"`
}

// SecretInfo is what the API shows of a secret file.
type SecretInfo struct {
	Name string `json:"name"`
	Mode uint32 `json:"mode"`
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
}

// StartVMOptions are the options of StartVMWithOptions.
type StartVMOptions struct {
	// SecretFiles, if not nil, replaces the VM's secret files for this run
	// (an empty slice: none).
	SecretFiles []SecretFile `json:"secret_files,omitempty"`
	// SecretFilesOnRestart is "drop" or "keep"; empty leaves it as it is.
	SecretFilesOnRestart string `json:"secret_files_on_restart,omitempty"`
}

// ExecResult holds command output from a VM.
type ExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// ListVMsFilter constrains VM listing.
type ListVMsFilter struct {
	Tags     []string
	TagMatch string
	// Hardware lists only VMs holding hardware.
	Hardware bool
}

// CreateVM creates a new virtual machine.
func (c *Client) CreateVM(ctx context.Context, params CreateVMParams) (*VM, error) {
	resp, err := c.post(ctx, "/v1/vms", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// ListVMs returns all VMs, optionally filtered by tags.
func (c *Client) ListVMs(ctx context.Context, filter ListVMsFilter) ([]VM, error) {
	path := "/v1/vms"
	q := url.Values{}
	if len(filter.Tags) > 0 {
		for _, t := range filter.Tags {
			q.Add("tag", t)
		}
		if filter.TagMatch != "" {
			q.Set("tag_match", filter.TagMatch)
		}
	}
	if filter.Hardware {
		q.Set("hardware", "true")
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, err := c.get(ctx, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	var vms []VM
	if err := json.NewDecoder(resp.Body).Decode(&vms); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return vms, nil
}

// GetVM retrieves a single VM by ID or name.
func (c *Client) GetVM(ctx context.Context, ref string) (*VM, error) {
	resp, err := c.get(ctx, "/v1/vms/"+url.PathEscape(ref))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// DeleteVM deletes a VM by ID or name.
func (c *Client) DeleteVM(ctx context.Context, ref string) error {
	resp, err := c.del(ctx, "/v1/vms/"+url.PathEscape(ref))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}

// StartVM starts a stopped or created VM.
func (c *Client) StartVM(ctx context.Context, ref string) error {
	return c.postExpectStatus(ctx, "/v1/vms/"+url.PathEscape(ref)+"/start", nil, http.StatusNoContent)
}

func (c *Client) vmAction(ctx context.Context, method, ref, action string, body any) (*VM, error) {
	path := "/v1/vms/" + url.PathEscape(ref) + "/" + action
	var resp *http.Response
	var err error
	if method == http.MethodDelete {
		resp, err = c.del(ctx, path)
	} else {
		resp, err = c.post(ctx, path, body)
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// HoldOptions are a hold's optional caller-supplied identity.
type HoldOptions struct {
	HoldID string `json:"hold_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// ReleaseOptions name the hold to release: Generation must be the VM's
// current hold_generation unless Force. Resume thaws a paused VM instead of
// stopping it.
type ReleaseOptions struct {
	Generation int64
	Force      bool
	Resume     bool
}

// PauseVM freezes a running VM's processes in place; its state reads paused.
func (c *Client) PauseVM(ctx context.Context, ref string) (*VM, error) {
	return c.vmAction(ctx, http.MethodPost, ref, "pause", nil)
}

// ResumeVM thaws a paused VM. A held VM has to be released first.
func (c *Client) ResumeVM(ctx context.Context, ref string) (*VM, error) {
	return c.vmAction(ctx, http.MethodPost, ref, "resume", nil)
}

// HoldVM keeps anything from starting or resuming the VM until ReleaseVM.
func (c *Client) HoldVM(ctx context.Context, ref string, opts HoldOptions) (*VM, error) {
	return c.vmAction(ctx, http.MethodPost, ref, "hold", opts)
}

// ReleaseVM ends the VM's hold named by opts. A paused VM is stopped (a fresh
// launch next time) unless opts.Resume. A stale generation answers 409.
func (c *Client) ReleaseVM(ctx context.Context, ref string, opts ReleaseOptions) (*VM, error) {
	q := url.Values{}
	q.Set("generation", strconv.FormatInt(opts.Generation, 10))
	if opts.Force {
		q.Set("force", "true")
	}
	if opts.Resume {
		q.Set("resume", "true")
	}
	return c.vmAction(ctx, http.MethodDelete, ref, "hold?"+q.Encode(), nil)
}

// InterruptVM holds a VM and pauses it if it is running.
func (c *Client) InterruptVM(ctx context.Context, ref string, opts HoldOptions) (*VM, error) {
	return c.vmAction(ctx, http.MethodPost, ref, "interrupt", opts)
}

// StartVMWithOptions starts a VM with the secret files to give it. Restarting a
// VM with new secret files is a stop and a start with them.
func (c *Client) StartVMWithOptions(ctx context.Context, ref string, opts StartVMOptions) error {
	body := map[string]any{}
	if opts.SecretFiles != nil {
		body["secret_files"] = opts.SecretFiles
	}
	if opts.SecretFilesOnRestart != "" {
		body["secret_files_on_restart"] = opts.SecretFilesOnRestart
	}
	return c.postExpectStatus(ctx, "/v1/vms/"+url.PathEscape(ref)+"/start", body, http.StatusNoContent)
}

// StopVM stops a running VM and waits until it has stopped. The VM then stays
// stopped, whatever its restart policy, until it is started explicitly.
func (c *Client) StopVM(ctx context.Context, ref string) error {
	return c.StopVMWithOptions(ctx, ref, StopVMOptions{})
}

// StopVMOptions are per-request stop settings.
type StopVMOptions struct {
	// GraceSec is how long the VM has to exit before it is killed (1-3600);
	// nil uses the VM's own setting.
	GraceSec *int `json:"grace_sec,omitempty"`
	// Async returns once the stop signal was sent, and the VM drains in the
	// background.
	Async bool `json:"async,omitempty"`
	// Force kills the VM at once, without its stop signal or grace period,
	// also cutting short a stop in progress. It can't be combined with
	// GraceSec.
	Force bool `json:"force,omitempty"`
}

// StopVMWithOptions is StopVM with per-request settings. A synchronous stop can
// take as long as the grace period, so the client's overall timeout does not
// apply to it; use ctx to give up earlier. Giving up does not cancel the stop.
func (c *Client) StopVMWithOptions(ctx context.Context, ref string, opts StopVMOptions) error {
	var body any
	if opts != (StopVMOptions{}) {
		body = opts
	}
	path := "/v1/vms/" + url.PathEscape(ref) + "/stop"
	if opts.Async {
		return c.postExpectStatus(ctx, path, body, http.StatusAccepted)
	}
	hc := *c.http
	hc.Timeout = 0
	patient := *c
	patient.http = &hc
	return patient.postExpectStatus(ctx, path, body, http.StatusNoContent)
}

// UpdateStopGrace sets how many seconds a VM has to exit after its stop signal
// before it is killed; 0 restores the default.
func (c *Client) UpdateStopGrace(ctx context.Context, ref string, graceSec int) (*VM, error) {
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref), map[string]int{"stop_grace_sec": graceSec})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// UpdateRunsAs sets the identity that runs inside a VM, which may then not
// stop, change or delete it; empty clears it.
func (c *Client) UpdateRunsAs(ctx context.Context, ref, runsAs string) (*VM, error) {
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref), map[string]string{"runs_as": runsAs})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// SetDeviceClasses replaces the hardware classes a stopped VM claims (gpu,
// npu, rdma; empty clears them). Its container is recreated.
func (c *Client) SetDeviceClasses(ctx context.Context, ref string, classes []string) (*VM, error) {
	if classes == nil {
		classes = []string{}
	}
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref), map[string][]string{"device_classes": classes})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// ExecVM executes a command in a VM and returns the buffered result.
func (c *Client) ExecVM(ctx context.Context, ref string, cmd []string) (*ExecResult, error) {
	resp, err := c.post(ctx, "/v1/vms/"+url.PathEscape(ref)+"/exec", map[string]any{"cmd": cmd})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[ExecResult](resp)
}

// ExecStreamVM executes a command in a VM and streams stdout/stderr via SSE.
// It returns the process exit code, or an error if the command could not be
// run. stdout and stderr writers receive the respective output chunks as they
// arrive. The client's timeout bounds only the connection, not the command;
// cancelling ctx ends the stream and kills it.
func (c *Client) ExecStreamVM(ctx context.Context, ref string, cmd []string, stdout, stderr io.Writer) (int, error) {
	resp, err := c.streamPost(ctx, "/v1/vms/"+url.PathEscape(ref)+"/exec/stream", map[string]any{"cmd": cmd})
	if err != nil {
		return -1, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return -1, err
	}

	// Parse SSE stream. Events have the format:
	//   event: <type>
	//   data: <json>
	//   <blank line>
	scanner := bufio.NewScanner(resp.Body)
	var eventType string
	exitCode := -1

	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			eventType = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			data := strings.TrimPrefix(line, "data: ")
			switch eventType {
			case "stdout":
				var v struct {
					Data string `json:"data"`
				}
				if err := json.Unmarshal([]byte(data), &v); err == nil {
					fmt.Fprint(stdout, v.Data)
				}
			case "stderr":
				var v struct {
					Data string `json:"data"`
				}
				if err := json.Unmarshal([]byte(data), &v); err == nil {
					fmt.Fprint(stderr, v.Data)
				}
			case "exit":
				var v struct {
					ExitCode int    `json:"exit_code"`
					Error    string `json:"error"`
				}
				if err := json.Unmarshal([]byte(data), &v); err == nil {
					if v.Error != "" {
						return -1, errors.New(v.Error)
					}
					exitCode = v.ExitCode
				}
			}
			eventType = ""
		}
	}
	if err := scanner.Err(); err != nil {
		return exitCode, fmt.Errorf("reading SSE stream: %w", err)
	}
	return exitCode, nil
}

// SetTags replaces all tags on a VM.
func (c *Client) SetTags(ctx context.Context, ref string, tags []string) (*VM, error) {
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/tags", map[string]any{"tags": tags})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// UpdateEnv replaces all environment variables on a VM: keys not in env are
// removed. Use PatchEnv to change individual keys.
func (c *Client) UpdateEnv(ctx context.Context, ref string, env map[string]string) (*VM, error) {
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/env", map[string]any{"env": env})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// PatchEnv sets the keys in set and removes the keys in unset, keeping every
// other environment variable on the VM.
func (c *Client) PatchEnv(ctx context.Context, ref string, set map[string]string, unset []string) (*VM, error) {
	body := map[string]any{}
	if len(set) > 0 {
		body["set"] = set
	}
	if len(unset) > 0 {
		body["unset"] = unset
	}
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref)+"/env", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// UpdateShell updates the default shell for a VM.
func (c *Client) UpdateShell(ctx context.Context, ref string, shell string) (*VM, error) {
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref), map[string]any{"shell": &shell})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// ExpandRootSize expands the root filesystem size of a VM.
// size is a human-readable size string like "2G" or "500M".
func (c *Client) ExpandRootSize(ctx context.Context, ref string, size string) (*VM, error) {
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref), map[string]string{"root_size": size})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// SyncShell detects and persists the VM's root shell from inside the running VM.
func (c *Client) SyncShell(ctx context.Context, ref string) (*VM, error) {
	resp, err := c.post(ctx, "/v1/vms/"+url.PathEscape(ref)+"/sync-shell", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// PrometheusTarget is a single target group in Prometheus HTTP SD format.
type PrometheusTarget struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

// PrometheusTargets returns the Prometheus HTTP service discovery targets.
func (c *Client) PrometheusTargets(ctx context.Context) ([]PrometheusTarget, error) {
	resp, err := c.get(ctx, "/v1/prometheus/targets")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	var targets []PrometheusTarget
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return targets, nil
}

// UpdateImage updates the OCI image for a stopped VM.
func (c *Client) UpdateImage(ctx context.Context, ref, image string) (*VM, error) {
	return c.UpdateImageWithOptions(ctx, ref, image, UpdateImageOptions{})
}

// UpdateImageOptions are the optional settings of an image update.
type UpdateImageOptions struct {
	// AllowRoot changes the VM's allow_root opt-in: nil keeps it and its
	// reason, true sets it (AllowRootReason required), false clears both.
	AllowRoot *bool `json:"allow_root,omitempty"`
	// AllowRootReason is why the VM must run as root, with AllowRoot true.
	AllowRootReason string `json:"allow_root_reason,omitempty"`
}

// UpdateImageWithOptions updates the OCI image for a stopped VM and can change
// its allow_root opt-in in the same update.
func (c *Client) UpdateImageWithOptions(ctx context.Context, ref, image string, opts UpdateImageOptions) (*VM, error) {
	body := struct {
		Image string `json:"image"`
		UpdateImageOptions
	}{image, opts}
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/image", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// ShareMount describes one host share attached to a VM: the entry it was
// attached as, its path in the container and whether the VM can write to it.
// The host path is never returned.
type ShareMount struct {
	Entry         string `json:"entry"`
	ContainerPath string `json:"container_path"`
	Writable      bool   `json:"writable"`
}

// UpdateShares replaces the host shares of a stopped VM, each "<share>" or
// "<share>/<subpath>". Shares configured with auto_attach are always kept.
func (c *Client) UpdateShares(ctx context.Context, ref string, shares []string) (*VM, error) {
	if shares == nil {
		shares = []string{}
	}
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/shares", map[string]any{"shares": shares})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// PatchShares attaches the host shares in add to a stopped VM and detaches those
// in remove, keeping the rest.
func (c *Client) PatchShares(ctx context.Context, ref string, add, remove []string) (*VM, error) {
	body := map[string]any{}
	if len(add) > 0 {
		body["add"] = add
	}
	if len(remove) > 0 {
		body["remove"] = remove
	}
	resp, err := c.patch(ctx, "/v1/vms/"+url.PathEscape(ref)+"/shares", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// UpdateResources changes the CPU core and memory limits of a stopped VM. nil
// leaves a limit as it is, and 0 removes it. The next start applies them.
func (c *Client) UpdateResources(ctx context.Context, ref string, cores, memoryGiB *int) (*VM, error) {
	body := map[string]int{}
	if cores != nil {
		body["cores"] = *cores
	}
	if memoryGiB != nil {
		body["memory_gib"] = *memoryGiB
	}
	return c.putResources(ctx, ref, body)
}

// UpdateResourcesMiB is UpdateResources with the memory limit in MiB. A whole
// number of GiB is sent as memory_gib, so daemons from before MiB limits
// accept it too.
func (c *Client) UpdateResourcesMiB(ctx context.Context, ref string, cores, memoryMiB *int) (*VM, error) {
	body := map[string]int{}
	if cores != nil {
		body["cores"] = *cores
	}
	if memoryMiB != nil {
		if *memoryMiB%1024 == 0 {
			body["memory_gib"] = *memoryMiB / 1024
		} else {
			body["memory_mib"] = *memoryMiB
		}
	}
	return c.putResources(ctx, ref, body)
}

func (c *Client) putResources(ctx context.Context, ref string, body map[string]int) (*VM, error) {
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/resources", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// UpdateRestartPolicy updates the restart policy and strategy for a VM.
func (c *Client) UpdateRestartPolicy(ctx context.Context, ref, policy, strategy string) (*VM, error) {
	return c.UpdateRestartPolicyWithLimit(ctx, ref, policy, strategy, nil)
}

// UpdateRestartPolicyWithLimit is UpdateRestartPolicy that also limits the tries
// in a row to restart the VM after its main process exited; 0 means no limit,
// and nil leaves the limit alone.
func (c *Client) UpdateRestartPolicyWithLimit(ctx context.Context, ref, policy, strategy string, maxTries *int) (*VM, error) {
	body := map[string]any{"restart_policy": policy, "restart_strategy": strategy}
	if maxTries != nil {
		body["restart_max_tries"] = *maxTries
	}
	return c.putVM(ctx, ref, "restart-policy", body)
}

// UpdateHealthCheck sets a VM's health check, or removes it if check is nil.
func (c *Client) UpdateHealthCheck(ctx context.Context, ref string, check *HealthCheck) (*VM, error) {
	if check == nil {
		return c.putVM(ctx, ref, "health-check", map[string]bool{"disabled": true})
	}
	return c.putVM(ctx, ref, "health-check", check)
}

func (c *Client) putVM(ctx context.Context, ref, what string, body any) (*VM, error) {
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/"+what, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

// MemoryLimitMiB returns the VM's memory limit in MiB (0 = no limit), also
// from daemons that only report memory_gib.
func (v *VM) MemoryLimitMiB() int {
	if v.MemoryMiB > 0 {
		return v.MemoryMiB
	}
	return v.MemoryGiB * 1024
}

// VMEndpoint is a network endpoint a VM declares: a port something inside the
// VM listens on. A "metrics" endpoint of a running VM is listed by
// GET /v1/sd/prometheus and scraped through Nexus. A "preview" endpoint is
// reached through /v1/vms/{id}/endpoints/{name}/proxy/.
type VMEndpoint struct {
	Name     string   `json:"name"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"` // http, https, tcp, tls or udp
	Roles    []string `json:"roles,omitempty"`
	Path     string   `json:"path,omitempty"` // for the role metrics; default /metrics
}

// HostShare is one host share a node offers, as the caller sees it. The host
// path is never returned.
type HostShare struct {
	Name          string `json:"name"`
	ContainerPath string `json:"container_path"`
	Writable      bool   `json:"writable"`
	AllowSubpaths bool   `json:"allow_subpaths"`
	SubpathsOnly  bool   `json:"subpaths_only"`
	AutoAttach    bool   `json:"auto_attach"`
	Restricted    bool   `json:"restricted"`
	// Attachable reports whether the caller may attach the share, or the
	// subpaths in AttachableSubpaths when a share_scope limits it to those.
	Attachable         bool     `json:"attachable"`
	AttachableSubpaths []string `json:"attachable_subpaths,omitempty"`
}

// ListHostShares lists the host shares the node offers and whether the caller
// may attach each one.
func (c *Client) ListHostShares(ctx context.Context) ([]HostShare, error) {
	resp, err := c.get(ctx, "/v1/host-shares")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	out, err := decodeJSON[[]HostShare](resp)
	if err != nil {
		return nil, err
	}
	return *out, nil
}
