// SPDX-License-Identifier: Apache-2.0

// Package mcp implements a Model Context Protocol (MCP) adapter for Nexus.
// It exposes VMService operations as MCP tools over Streamable HTTP.
package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
)

// NewHandler creates an http.Handler that serves the Nexus MCP endpoint.
func NewHandler(svc *app.VMService, health *app.HealthService) http.Handler {
	s := server.NewMCPServer(
		"nexus",
		"1.0.0",
		server.WithToolCapabilities(true),
	)
	RegisterTools(s, svc, health)
	return server.NewStreamableHTTPServer(s)
}

// RegisterTools adds the VM, backup, drive, device, template, snapshot, and health tools
// to an existing MCPServer (allowing unified single-endpoint hosting with scheduler tools).
func RegisterTools(s *server.MCPServer, svc *app.VMService, health *app.HealthService) {
	registerVMLifecycleTools(s, svc)
	registerVMExecTools(s, svc)
	registerVMManagementTools(s, svc)
	registerBackupTools(s, svc)
	registerDriveTools(s, svc)
	registerDriveSnapshotTools(s, svc)
	registerDeviceTools(s, svc)
	registerTemplateTools(s, svc)
	registerSnapshotTools(s, svc)
	registerNetworkTools(s, svc)
	registerHealthTools(s, health)
}

// jsonResult marshals v as JSON and returns it as a text tool result.
func jsonResult(v any) (*mcp.CallToolResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return mcp.NewToolResultErrorf("marshal: %v", err), nil
	}
	return mcp.NewToolResultText(string(b)), nil
}

// mcpVM is a VM as the MCP tools return it: domain.VM's fields plus MemoryGiB,
// memory rounded up to GiB for readers from before memory was kept in MiB.
type mcpVM struct {
	*domain.VM
	MemoryGiB int
	// Hardware has the same shape as the HTTP API's hardware object; absent
	// when the VM holds none. Never carries raw host paths.
	Hardware *mcpHardware `json:"hardware,omitempty"`
}

type mcpHardware struct {
	DeviceClasses []string            `json:"device_classes"`
	Resolved      []mcpResolvedDevice `json:"resolved,omitempty"`
	Devices       []mcpHardwareDevice `json:"devices,omitempty"`
}

type mcpResolvedDevice struct {
	Class  string `json:"class"`
	Shared bool   `json:"shared"`
}

type mcpHardwareDevice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Class  string `json:"class"`
	Shared bool   `json:"shared"`
}

// toMCPVMWithHardware is toMCPVM with the VM's hardware filled in.
func toMCPVMWithHardware(ctx context.Context, svc *app.VMService, vm *domain.VM) mcpVM {
	out := toMCPVM(vm)
	hw := svc.VMHardware(ctx, vm)
	if hw == nil {
		return out
	}
	h := &mcpHardware{DeviceClasses: make([]string, len(hw.DeviceClasses))}
	for i, c := range hw.DeviceClasses {
		h.DeviceClasses[i] = string(c)
	}
	for _, r := range hw.Resolved {
		h.Resolved = append(h.Resolved, mcpResolvedDevice{Class: string(r.Class), Shared: r.Shared})
	}
	for _, d := range hw.Devices {
		h.Devices = append(h.Devices, mcpHardwareDevice{ID: d.ID, Name: d.Name, Class: string(d.Class), Shared: d.Shared})
	}
	out.Hardware = h
	return out
}

func toMCPVM(vm *domain.VM) mcpVM {
	return mcpVM{VM: vm, MemoryGiB: domain.MiBToGiBCeil(vm.MemoryMiB)}
}

// vmResult returns vm as a JSON tool result.
func vmResult(vm *domain.VM) (*mcp.CallToolResult, error) {
	if vm == nil {
		return vmResult(vm)
	}
	return jsonResult(toMCPVM(vm))
}

// optionalInt reads an optional integer argument: nil when absent or null.
// A value that isn't a number reads as -1, which validation rejects.
func optionalInt(req mcp.CallToolRequest, key string) *int {
	if raw, ok := req.GetArguments()[key]; !ok || raw == nil {
		return nil
	}
	n := mcp.ParseInt(req, key, -1)
	return &n
}

// memoryArg reads memory_mib and memory_gib into one limit in MiB (nil when
// neither is given).
func memoryArg(req mcp.CallToolRequest) (*int, error) {
	return domain.ResolveMemoryMiB(optionalInt(req, "memory_mib"), optionalInt(req, "memory_gib"))
}

// errResult returns a tool-level error result.
func errResult(err error) (*mcp.CallToolResult, error) {
	return mcp.NewToolResultError(err.Error()), nil
}

// requireString extracts a required string argument from the request.
// Returns empty string and a tool error result if missing.
func requireString(req mcp.CallToolRequest, key string) (string, *mcp.CallToolResult) {
	v := mcp.ParseString(req, key, "")
	if v == "" {
		return "", mcp.NewToolResultErrorf("%s is required", key)
	}
	return v, nil
}

// parseHealthCheck parses a health check given as a JSON object, "" meaning
// none. A misspelled field is an error, not a silent default.
func parseHealthCheck(s string) (*domain.HealthCheck, error) {
	if s == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	var check *domain.HealthCheck
	if err := dec.Decode(&check); err != nil || check == nil {
		return nil, fmt.Errorf("the health check must be a JSON object: %v: %w", err, domain.ErrValidation)
	}
	return check, nil
}

// registerVMLifecycleTools registers vm_create, vm_list, vm_get, vm_delete,
// vm_start, and vm_stop tools.
func registerVMLifecycleTools(s *server.MCPServer, svc *app.VMService) {
	// vm_create
	s.AddTool(mcp.NewTool("vm_create",
		mcp.WithDescription("Create a new VM. Usage: vm_create(name: \"myvm\", image: \"alpine:latest\", restart_policy: \"always\")"),
		mcp.WithString("name", mcp.Description("VM name"), mcp.Required()),
		mcp.WithString("image", mcp.Description("OCI image")),
		mcp.WithString("runtime", mcp.Description("Container runtime handler")),
		mcp.WithString("network_id", mcp.Description("Virtual network ID or name (optional)")),
		mcp.WithString("root_size", mcp.Description("Root filesystem size limit (e.g. 1G, 500M)")),
		mcp.WithNumber("cores", mcp.Description("CPU core limit (0 = no limit)")),
		mcp.WithNumber("memory_mib", mcp.Description("Memory limit in MiB, e.g. 768 (0 = no limit)")),
		mcp.WithNumber("memory_gib", mcp.Description("Memory limit in whole GiB (stored as x 1024 MiB); with memory_mib both must agree")),
		mcp.WithString("restart_policy", mcp.Description("Restart policy (none, on-boot, always)")),
		mcp.WithString("restart_strategy", mcp.Description("Restart strategy (immediate, backoff, fixed)")),
		mcp.WithNumber("restart_max_tries", mcp.Description("Under restart policy always, give up after this many tries in a row (default 0 = never)")),
		mcp.WithString("health_check", mcp.Description("Health check as JSON object, as for vm_health_check")),
		mcp.WithNumber("stop_grace_sec", mcp.Description("Seconds the VM has to exit after its stop signal before it is killed (default 10, max 3600)")),
		mcp.WithString("runs_as", mcp.Description("Identity that runs inside the VM. It may not stop, change or delete the VM; another identity has to")),
		mcp.WithString("shell", mcp.Description("Default shell for console sessions")),
		mcp.WithBoolean("init", mcp.Description("Run the image's init system instead of its command; needs the vm:privileged permission unless the runtime is Kata")),
		mcp.WithBoolean("nested_containers", mcp.Description("Let the VM run containers of its own, e.g. with Podman. Needs a Kata runtime and the vm:nested-containers or vm:privileged permission")),
		mcp.WithString("template", mcp.Description("Name or ID of the provisioning template. Turns on init, and needs what init needs. Without it, init picks the template for the image's distro")),
		mcp.WithString("env", mcp.Description("Environment variables as JSON object (e.g. {\"KEY\": \"value\"})")),
		mcp.WithString("labels", mcp.Description("Free key=value labels as JSON object (e.g. {\"team\": \"build\"}); carried on the VM's events")),
		mcp.WithString("project_id", mcp.Description("Opaque ID of the Hive project the VM belongs to (beside its owner)")),
		mcp.WithString("endpoints", mcp.Description("Declared endpoints as a JSON array, e.g. [{\"name\": \"metrics\", \"port\": 9100, \"protocol\": \"http\", \"roles\": [\"metrics\"]}]")),
		mcp.WithString("user", mcp.Description("Numeric UID:GID the container runs as, e.g. 1000:1000, instead of the image's USER")),
		mcp.WithString("additional_gids", mcp.Description("Supplementary numeric group IDs as a JSON array (e.g. [44, 105])")),
		mcp.WithBoolean("allow_root", mcp.Description("Allow the container to run as uid 0; without it a root image is refused. Needs allow_root_reason")),
		mcp.WithString("allow_root_reason", mcp.Description("Why the VM must run as root; required with allow_root (audited)")),
		mcp.WithArray("device_classes", mcp.WithStringItems(), mcp.Description("Host hardware classes the VM claims at each start: gpu, npu or rdma (needs a memory limit; not under Kata)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}

		params := domain.CreateVMParams{
			Name:             name,
			Image:            mcp.ParseString(req, "image", ""),
			Runtime:          mcp.ParseString(req, "runtime", ""),
			NetworkID:        mcp.ParseString(req, "network_id", ""),
			Shell:            mcp.ParseString(req, "shell", ""),
			StopGraceSec:     mcp.ParseInt(req, "stop_grace_sec", 0),
			RunsAs:           mcp.ParseString(req, "runs_as", ""),
			RestartPolicy:    domain.RestartPolicy(mcp.ParseString(req, "restart_policy", "")),
			RestartStrategy:  domain.RestartStrategy(mcp.ParseString(req, "restart_strategy", "")),
			RestartMaxTries:  mcp.ParseInt(req, "restart_max_tries", 0),
			Init:             mcp.ParseBoolean(req, "init", false),
			NestedContainers: mcp.ParseBoolean(req, "nested_containers", false),
			TemplateName:     mcp.ParseString(req, "template", ""),
			User:             mcp.ParseString(req, "user", ""),
			AllowRoot:        mcp.ParseBoolean(req, "allow_root", false),
			AllowRootReason:  mcp.ParseString(req, "allow_root_reason", ""),
		}
		deviceClasses, err := app.NormalizeVMDeviceClasses(req.GetStringSlice("device_classes", nil))
		if err != nil {
			return errResult(err)
		}
		params.DeviceClasses = deviceClasses
		if gidsStr := mcp.ParseString(req, "additional_gids", ""); gidsStr != "" {
			if err := json.Unmarshal([]byte(gidsStr), &params.AdditionalGIDs); err != nil {
				return errResult(fmt.Errorf("additional_gids must be a JSON array of numbers: %w", err))
			}
		}

		check, err := parseHealthCheck(mcp.ParseString(req, "health_check", ""))
		if err != nil {
			return errResult(err)
		}
		params.HealthCheck = check
		if cores := optionalInt(req, "cores"); cores != nil {
			params.Cores = *cores
		}
		memoryMiB, err := memoryArg(req)
		if err != nil {
			return errResult(err)
		}
		if memoryMiB != nil {
			params.MemoryMiB = *memoryMiB
		}

		rootSizeStr := mcp.ParseString(req, "root_size", "")
		if rootSizeStr != "" {
			size, err := parseByteSize(rootSizeStr)
			if err != nil {
				return errResult(err)
			}
			params.RootSize = size
		}

		if envStr := mcp.ParseString(req, "env", ""); envStr != "" {
			var envMap map[string]string
			if err := json.Unmarshal([]byte(envStr), &envMap); err != nil {
				return errResult(fmt.Errorf("env must be a JSON object: %w", err))
			}
			params.Env = envMap
		}
		if labelsStr := mcp.ParseString(req, "labels", ""); labelsStr != "" {
			var labels map[string]string
			if err := json.Unmarshal([]byte(labelsStr), &labels); err != nil {
				return errResult(fmt.Errorf("labels must be a JSON object of strings: %w", err))
			}
			params.Labels = labels
		}
		params.ProjectID = mcp.ParseString(req, "project_id", "")
		if epStr := mcp.ParseString(req, "endpoints", ""); epStr != "" {
			var eps []domain.VMEndpoint
			if err := json.Unmarshal([]byte(epStr), &eps); err != nil {
				return errResult(fmt.Errorf("endpoints must be a JSON array of endpoints: %w", err))
			}
			params.Endpoints = eps
		}

		vm, err := svc.CreateVM(ctx, params)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPVMWithHardware(ctx, svc, vm))
	})

	// vm_list
	s.AddTool(mcp.NewTool("vm_list",
		mcp.WithDescription("List VMs"),
		mcp.WithString("role", mcp.Description("Filter by VM role (agent or service)")),
		mcp.WithBoolean("hardware", mcp.Description("List only VMs holding hardware (declared device classes or attached host devices)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		onlyHardware := mcp.ParseBoolean(req, "hardware", false)
		filter := domain.VMFilter{}
		if role := mcp.ParseString(req, "role", ""); role != "" {
			filter.Tags = []string{role}
		}
		vms, err := svc.ListVMs(ctx, filter)
		if err != nil {
			return errResult(err)
		}
		out := make([]mcpVM, 0, len(vms))
		for _, vm := range vms {
			v := toMCPVMWithHardware(ctx, svc, vm)
			if onlyHardware && v.Hardware == nil {
				continue
			}
			out = append(out, v)
		}
		return jsonResult(out)
	})

	// vm_get
	s.AddTool(mcp.NewTool("vm_get",
		mcp.WithDescription("Get a VM by ID or name. Usage: vm_get(id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		vm, err := svc.GetVM(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPVMWithHardware(ctx, svc, vm))
	})

	// vm_delete
	s.AddTool(mcp.NewTool("vm_delete",
		mcp.WithDescription("Delete a VM. Usage: vm_delete(id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteVM(ctx, id); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("deleted"), nil
	})

	// vm_start
	s.AddTool(mcp.NewTool("vm_start",
		mcp.WithDescription("Start a VM. Usage: vm_start(id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.StartVM(ctx, id); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("started"), nil
	})

	for _, t := range []struct {
		name, desc, done string
		fn               func(context.Context, string, mcp.CallToolRequest) (*domain.VM, error)
	}{
		{"vm_pause", "Pause a running VM: freeze its processes in place, keeping memory and state. Usage: vm_pause(id: \"myvm\")", "paused", plainVM(svc.PauseVM)},
		{"vm_resume", "Resume a paused VM. A held VM has to be released first. Usage: vm_resume(id: \"myvm\")", "resumed", plainVM(svc.ResumeVM)},
		{"vm_hold", "Hold a VM: no restart policy, health restart, reaper, start or resume brings it back until vm_release. Optional hold_id and reason. Usage: vm_hold(id: \"myvm\", reason: \"looking\")", "held", withHold(svc.HoldVM)},
		{"vm_interrupt", "Interrupt a VM: hold it and pause it if it is running, in one call. Optional hold_id and reason. Usage: vm_interrupt(id: \"myvm\")", "interrupted", withHold(svc.InterruptVM)},
	} {
		s.AddTool(mcp.NewTool(t.name,
			mcp.WithDescription(t.desc),
			mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
			mcp.WithString("hold_id", mcp.Description("vm_hold, vm_interrupt: opaque caller id of the hold")),
			mcp.WithString("reason", mcp.Description("vm_hold, vm_interrupt: why the VM is held")),
		), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			id, errRes := requireString(req, "id")
			if errRes != nil {
				return errRes, nil
			}
			vm, err := t.fn(ctx, id, req)
			if err != nil {
				return errResult(err)
			}
			state := string(vm.State)
			if vm.Paused && vm.State == domain.VMStateRunning {
				state = string(domain.VMStatePaused)
			}
			return mcp.NewToolResultText(fmt.Sprintf("%s: %s is %s, held=%t, hold_generation=%d", t.done, vm.Name, state, vm.Held, vm.HoldGeneration)), nil
		})
	}

	// vm_release
	s.AddTool(mcp.NewTool("vm_release",
		mcp.WithDescription("Release a VM's hold. Name the current hold_generation (from vm_get) or set force. A paused (interrupted) VM is stopped, so its next start is a fresh launch; resume: true thaws it instead and continues the interrupted command. Usage: vm_release(id: \"myvm\", generation: 3)"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithNumber("generation", mcp.Description("The VM's current hold_generation")),
		mcp.WithBoolean("force", mcp.Description("Release whatever the generation (logged)")),
		mcp.WithBoolean("resume", mcp.Description("Thaw a paused VM, continuing the interrupted command, instead of stopping it")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		args := req.GetArguments()
		opts := app.ReleaseOptions{}
		if g, ok := args["generation"].(float64); ok {
			opts.Generation = int64(g)
		}
		opts.Force, _ = args["force"].(bool)
		opts.Resume, _ = args["resume"].(bool)
		vm, err := svc.ReleaseVM(ctx, id, opts)
		if err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText(fmt.Sprintf("released: %s is %s, held=%t, hold_generation=%d", vm.Name, vm.State, vm.Held, vm.HoldGeneration)), nil
	})

	// vm_stop
	s.AddTool(mcp.NewTool("vm_stop",
		mcp.WithDescription("Stop a VM: send its stop signal, then kill it if it has not exited within the grace period. The VM then stays stopped, whatever its restart policy and also across daemon restarts, until it is started explicitly. Use async for long grace periods. Usage: vm_stop(id: \"myvm\") or vm_stop(id: \"myvm\", grace_sec: 1800, async: true)"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithNumber("grace_sec", mcp.Description("Seconds to wait before killing the VM, for this stop only (1-3600; default: the VM's stop_grace_sec)")),
		mcp.WithBoolean("async", mcp.Description("Return once the stop signal was sent and drain in the background, instead of waiting until the VM has stopped")),
		mcp.WithBoolean("force", mcp.Description("Kill the VM at once, without its stop signal or grace period, for a guest that no longer responds; also cuts short a stop in progress. Can't be combined with grace_sec")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		opts := app.StopVMOptions{Async: mcp.ParseBoolean(req, "async", false), Force: mcp.ParseBoolean(req, "force", false)}
		if raw, ok := req.GetArguments()["grace_sec"]; ok && raw != nil {
			sec := mcp.ParseInt(req, "grace_sec", 0) // 0 is rejected as invalid
			opts.GraceSec = &sec
		}
		if err := svc.StopVMWithOptions(ctx, id, opts); err != nil {
			return errResult(err)
		}
		if opts.Async {
			return mcp.NewToolResultText("stopping in the background"), nil
		}
		return mcp.NewToolResultText("stopped"), nil
	})
}

// registerVMExecTools registers the vm_exec tool.
func registerVMExecTools(s *server.MCPServer, svc *app.VMService) {
	// vm_exec
	s.AddTool(mcp.NewTool("vm_exec",
		mcp.WithDescription("Execute a command in a running VM. Usage: vm_exec(id: \"myvm\", cmd: [\"ls\", \"-la\"])"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("cmd", mcp.Description("Command as JSON array (e.g. [\"ls\",\"-la\"])"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		cmdStr, errRes := requireString(req, "cmd")
		if errRes != nil {
			return errRes, nil
		}

		var cmd []string
		if err := json.Unmarshal([]byte(cmdStr), &cmd); err != nil {
			return errResult(fmt.Errorf("cmd must be a JSON array of strings: %w", err))
		}

		var stdoutBuf, stderrBuf bytes.Buffer
		stdoutW := &notifyWriter{srv: s, ctx: ctx, method: "run_command.stdout", buf: &stdoutBuf}
		stderrW := &notifyWriter{srv: s, ctx: ctx, method: "run_command.stderr", buf: &stderrBuf}
		exitCode, err := svc.ExecStreamVM(ctx, id, cmd, stdoutW, stderrW)
		if err != nil {
			return errResult(err)
		}

		return jsonResult(map[string]any{
			"exit_code": exitCode,
			"stdout":    stdoutBuf.String(),
			"stderr":    stderrBuf.String(),
		})
	})
}

// registerVMManagementTools registers vm_patch, vm_update_resources,
// vm_restart_policy and the other tools that change a VM's settings.
func registerVMManagementTools(s *server.MCPServer, svc *app.VMService) {
	// vm_patch — update image or expand root size
	s.AddTool(mcp.NewTool("vm_patch",
		mcp.WithDescription("Update a VM's image, stop grace period, runs_as or root filesystem size, one per call. Usage: vm_patch(id: \"myvm\", image: \"nginx:latest\") or vm_patch(id: \"myvm\", root_size: \"2G\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("image", mcp.Description("New OCI image (requires stopped VM)")),
		mcp.WithBoolean("allow_root", mcp.Description("With image: true lets the new container run as uid 0 (needs allow_root_reason), false clears the VM's allow_root and its reason; omitted keeps both")),
		mcp.WithString("allow_root_reason", mcp.Description("With image and allow_root: true: why the VM must run as root")),
		mcp.WithNumber("stop_grace_sec", mcp.Description("Seconds the VM has to exit after its stop signal before it is killed (0 = default of 10, max 3600)")),
		mcp.WithString("runs_as", mcp.Description("Identity that runs inside the VM, which may then not stop, change or delete it; empty clears it. Applies at once, also to a running VM. That identity can't change it")),
		mcp.WithString("root_size", mcp.Description("New root size (e.g. 2G) — must be larger than current")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}

		if imageStr := mcp.ParseString(req, "image", ""); imageStr != "" {
			var opts app.UpdateImageOptions
			if raw, ok := req.GetArguments()["allow_root"]; ok && raw != nil {
				allow := mcp.ParseBoolean(req, "allow_root", false)
				opts.AllowRoot = &allow
			}
			opts.AllowRootReason = mcp.ParseString(req, "allow_root_reason", "")
			vm, err := svc.UpdateImageWithOptions(ctx, id, imageStr, opts)
			if err != nil {
				return errResult(err)
			}
			return vmResult(vm)
		}

		if raw, ok := req.GetArguments()["stop_grace_sec"]; ok && raw != nil {
			vm, err := svc.UpdateStopGrace(ctx, id, mcp.ParseInt(req, "stop_grace_sec", -1))
			if err != nil {
				return errResult(err)
			}
			return vmResult(vm)
		}

		if raw, ok := req.GetArguments()["runs_as"]; ok && raw != nil {
			runsAs, isString := raw.(string)
			if !isString {
				return mcp.NewToolResultErrorf("runs_as must be a string"), nil
			}
			vm, err := svc.UpdateRunsAs(ctx, id, runsAs)
			if err != nil {
				return errResult(err)
			}
			return vmResult(vm)
		}

		sizeStr := mcp.ParseString(req, "root_size", "")
		if sizeStr == "" {
			return mcp.NewToolResultErrorf("image, stop_grace_sec, runs_as or root_size is required"), nil
		}

		newSize, err := parseByteSize(sizeStr)
		if err != nil {
			return errResult(err)
		}

		if err := svc.ExpandRootSize(ctx, id, newSize); err != nil {
			return errResult(err)
		}

		vm, err := svc.GetVM(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})

	// vm_update_resources
	s.AddTool(mcp.NewTool("vm_update_resources",
		mcp.WithDescription("Change the CPU cores and memory of a stopped VM; the next start applies them. Give one or both; memory as memory_mib or memory_gib. Usage: vm_update_resources(id: \"myvm\", cores: 4, memory_mib: 768)"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithNumber("cores", mcp.Description("CPU core limit (0 = no limit; omitted = unchanged)")),
		mcp.WithNumber("memory_mib", mcp.Description("Memory limit in MiB, e.g. 768 (0 = no limit; omitted = unchanged)")),
		mcp.WithNumber("memory_gib", mcp.Description("Memory limit in whole GiB (0 = no limit; omitted = unchanged); with memory_mib both must agree")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		memoryMiB, err := memoryArg(req)
		if err != nil {
			return errResult(err)
		}
		vm, err := svc.UpdateResources(ctx, id, optionalInt(req, "cores"), memoryMiB)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})

	// vm_restart_policy
	s.AddTool(mcp.NewTool("vm_restart_policy",
		mcp.WithDescription("Update the restart policy and strategy for a VM. Usage: vm_restart_policy(id: \"myvm\", restart_policy: \"always\", restart_strategy: \"backoff\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("restart_policy", mcp.Description("Restart policy (none, on-boot, always)"), mcp.Required()),
		mcp.WithString("restart_strategy", mcp.Description("Restart strategy (immediate, backoff, fixed)"), mcp.Required()),
		mcp.WithNumber("restart_max_tries", mcp.Description("Under policy always, give up after this many tries in a row (0 = never; omitted = unchanged)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		policy, errRes := requireString(req, "restart_policy")
		if errRes != nil {
			return errRes, nil
		}
		strategy, errRes := requireString(req, "restart_strategy")
		if errRes != nil {
			return errRes, nil
		}

		var maxTries *int
		if raw, ok := req.GetArguments()["restart_max_tries"]; ok && raw != nil {
			n := mcp.ParseInt(req, "restart_max_tries", -1) // -1 is rejected as invalid
			maxTries = &n
		}
		vm, err := svc.UpdateRestartPolicyWithLimit(ctx, id,
			domain.RestartPolicy(policy),
			domain.RestartStrategy(strategy), maxTries)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})

	// vm_health_check
	s.AddTool(mcp.NewTool("vm_health_check",
		mcp.WithDescription("Set or remove a VM's health check. A VM that keeps failing it is restarted, a limited number of times. Usage: vm_health_check(id: \"myvm\", check: \"{\\\"http\\\":{\\\"port\\\":8080,\\\"path\\\":\\\"/livez\\\"}}\") or, to remove it, vm_health_check(id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("check", mcp.Description("JSON object with http ({port, path}) or command (array), and optionally failure_exit_codes, interval_sec, timeout_sec, start_period_sec, failure_threshold, timeout_threshold_sec, max_restarts. Omit to remove the check")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		check, err := parseHealthCheck(mcp.ParseString(req, "check", ""))
		if err != nil {
			return errResult(err)
		}
		vm, err := svc.UpdateHealthCheck(ctx, id, check)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})

	// vm_sync_shell
	s.AddTool(mcp.NewTool("vm_sync_shell",
		mcp.WithDescription("Detect and sync the root user's default shell from a running VM. Usage: vm_sync_shell(id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		vm, err := svc.SyncShell(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})

	// vm_env
	s.AddTool(mcp.NewTool("vm_env",
		mcp.WithDescription("Get or set environment variables for a VM. Setting merges into the existing environment (other keys are kept); unset removes keys; replace=true makes env the whole environment. Usage: vm_env(id: \"myvm\", env: {\"KEY\": \"value\"}, unset: [\"OLD\"])"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("env", mcp.Description("Env vars to set as JSON object — omit env and unset to get current")),
		mcp.WithString("unset", mcp.Description("Env var names to remove, as a JSON array of strings")),
		mcp.WithBoolean("replace", mcp.Description("Replace the whole environment with env instead of merging (removes all other keys)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}

		envStr := mcp.ParseString(req, "env", "")
		unsetStr := mcp.ParseString(req, "unset", "")
		replace := mcp.ParseBoolean(req, "replace", false)
		if envStr == "" && unsetStr == "" && !replace {
			// Get mode — return current env.
			env, err := svc.VMEnv(ctx, id)
			if err != nil {
				return errResult(err)
			}
			return jsonResult(env)
		}

		var envMap map[string]string
		if envStr != "" {
			if err := json.Unmarshal([]byte(envStr), &envMap); err != nil {
				return errResult(fmt.Errorf("env must be a JSON object: %w", err))
			}
		}
		var unset []string
		if unsetStr != "" {
			if err := json.Unmarshal([]byte(unsetStr), &unset); err != nil {
				return errResult(fmt.Errorf("unset must be a JSON array of strings: %w", err))
			}
		}
		if replace {
			if len(unset) > 0 {
				return errResult(fmt.Errorf("replace and unset cannot be combined"))
			}
			vm, err := svc.UpdateEnv(ctx, id, envMap)
			if err != nil {
				return errResult(err)
			}
			return vmResult(vm)
		}
		vm, err := svc.PatchEnv(ctx, id, envMap, unset)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})
}

// registerBackupTools registers vm_export and vm_import tools.
func registerBackupTools(s *server.MCPServer, svc *app.VMService) {
	// vm_export
	s.AddTool(mcp.NewTool("vm_export",
		mcp.WithDescription("Export a stopped VM as a base64-encoded tar.zst archive. Usage: vm_export(id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithBoolean("include_devices", mcp.Description("Include device mappings in export")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		includeDevices := mcp.ParseBoolean(req, "include_devices", false)

		var buf bytes.Buffer
		if err := svc.ExportVM(ctx, id, includeDevices, &buf); err != nil {
			return errResult(err)
		}

		encoded := base64.StdEncoding.EncodeToString(buf.Bytes())
		return jsonResult(map[string]any{
			"archive_base64": encoded,
			"size_bytes":     buf.Len(),
		})
	})

	// vm_import
	s.AddTool(mcp.NewTool("vm_import",
		mcp.WithDescription("Import a VM from a base64-encoded tar.zst archive. Usage: vm_import(archive_base64: \"...\")"),
		mcp.WithString("archive_base64", mcp.Description("Base64-encoded archive data"), mcp.Required()),
		mcp.WithBoolean("strict_devices", mcp.Description("Fail if device mappings cannot be restored")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		archiveStr, errRes := requireString(req, "archive_base64")
		if errRes != nil {
			return errRes, nil
		}
		strictDevices := mcp.ParseBoolean(req, "strict_devices", false)

		data, err := base64.StdEncoding.DecodeString(archiveStr)
		if err != nil {
			return errResult(fmt.Errorf("invalid base64: %w", err))
		}

		result, err := svc.ImportVM(ctx, bytes.NewReader(data), strictDevices)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(result)
	})
}

// toMCPDrive returns d as the MCP tools return it: with the tier always named.
func toMCPDrive(d *domain.Drive) *domain.Drive {
	out := *d
	out.Tier = d.EffectiveTier()
	return &out
}

// registerDriveTools registers drive_create, drive_list, drive_get,
// drive_delete, drive_attach, drive_detach, drive_clone, drive_set_owner,
// drive_pin_hot and drive_stage_hot tools.
func registerDriveTools(s *server.MCPServer, svc *app.VMService) {
	// drive_create
	s.AddTool(mcp.NewTool("drive_create",
		mcp.WithDescription("Create a new persistent data drive. Usage: drive_create(name: \"data\", size: \"1G\", mount_path: \"/data\")"),
		mcp.WithString("name", mcp.Description("Drive name"), mcp.Required()),
		mcp.WithString("size", mcp.Description("Size (e.g. 1G, 500Mi)"), mcp.Required()),
		mcp.WithString("mount_path", mcp.Description("Mount path inside VM (e.g. /data)"), mcp.Required()),
		mcp.WithArray("tags", mcp.WithStringItems(), mcp.Description("Drive tags; with the owner they decide which vm_scope covers the drive")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		size, errRes := requireString(req, "size")
		if errRes != nil {
			return errRes, nil
		}
		mountPath, errRes := requireString(req, "mount_path")
		if errRes != nil {
			return errRes, nil
		}

		drive, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
			Name:      name,
			Size:      size,
			MountPath: mountPath,
			Tags:      req.GetStringSlice("tags", nil),
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(drive))
	})

	// drive_list
	s.AddTool(mcp.NewTool("drive_list",
		mcp.WithDescription("List all drives"),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		drives, err := svc.ListDrives(ctx)
		if err != nil {
			return errResult(err)
		}
		out := make([]*domain.Drive, len(drives))
		for i, d := range drives {
			out[i] = toMCPDrive(d)
		}
		return jsonResult(out)
	})

	// drive_get
	s.AddTool(mcp.NewTool("drive_get",
		mcp.WithDescription("Get a drive by ID or name. Usage: drive_get(id: \"data\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		drive, err := svc.GetDrive(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(drive))
	})

	// drive_delete
	s.AddTool(mcp.NewTool("drive_delete",
		mcp.WithDescription("Delete a drive (must be detached from every VM). Usage: drive_delete(id: \"data\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteDrive(ctx, id); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("deleted"), nil
	})

	// drive_set_owner
	s.AddTool(mcp.NewTool("drive_set_owner",
		mcp.WithDescription("Assign a drive's owner and replace its tags, which decide which vm_scope covers it. "+
			"Operators only (a rule granting \"*\" or node:admin, the local host or a cluster peer). "+
			"Usage: drive_set_owner(id: \"data\", owner: \"agent-a\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
		mcp.WithString("owner", mcp.Description("New owning principal identity"), mcp.Required()),
		mcp.WithArray("tags", mcp.WithStringItems(), mcp.Description("New drive tags; replaces the current ones")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		owner, errRes := requireString(req, "owner")
		if errRes != nil {
			return errRes, nil
		}
		drive, err := svc.SetDriveOwner(ctx, id, owner, req.GetStringSlice("tags", nil))
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(drive))
	})

	// drive_resize
	s.AddTool(mcp.NewTool("drive_resize",
		mcp.WithDescription("Grow or shrink a drive, live (it may stay attached to running VMs). Shrinking fails if the drive uses more than the new size or its usage can't be measured. Usage: drive_resize(id: \"data\", size: \"20G\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
		mcp.WithString("size", mcp.Description("New drive size (e.g. 20G, 512M)"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		size, errRes := requireString(req, "size")
		if errRes != nil {
			return errRes, nil
		}
		drive, err := svc.ResizeDrive(ctx, id, size)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(drive))
	})

	// drive_pin_hot
	s.AddTool(mcp.NewTool("drive_pin_hot",
		mcp.WithDescription("Pin a drive on the hot tier so idle tiering never moves it, or unpin it with pin: false. Pinning a cold drive does not stage it back immediately. Usage: drive_pin_hot(id: \"data\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
		mcp.WithBoolean("pin", mcp.Description("Pin (true, default) or unpin (false)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		drive, err := svc.SetDrivePinHot(ctx, id, mcp.ParseBoolean(req, "pin", true))
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(drive))
	})

	// drive_stage_hot
	s.AddTool(mcp.NewTool("drive_stage_hot",
		mcp.WithDescription("Stage a cold drive back to the hot tier now instead of when it is next used. Does nothing to a hot drive. Usage: drive_stage_hot(id: \"data\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		drive, err := svc.StageDriveHot(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(toMCPDrive(drive))
	})

	// drive_attach
	s.AddTool(mcp.NewTool("drive_attach",
		mcp.WithDescription("Attach a drive to a stopped VM. A drive may be attached read-only to any number of VMs plus writable to at most one. Usage: drive_attach(id: \"data\", vm_id: \"myvm\", read_only: true)"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
		mcp.WithString("vm_id", mcp.Description("VM ID or name to attach to"), mcp.Required()),
		mcp.WithBoolean("read_only", mcp.Description("Mount read-only for this attachment (default false)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		vmID, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.AttachDriveWithOptions(ctx, id, vmID,
			app.AttachDriveOptions{ReadOnly: mcp.ParseBoolean(req, "read_only", false)}); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("attached"), nil
	})

	// drive_detach
	s.AddTool(mcp.NewTool("drive_detach",
		mcp.WithDescription("Detach a drive from a stopped VM; other VMs keep it. vm_id is required when the drive is attached to several VMs. Usage: drive_detach(id: \"data\", vm_id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("Drive ID or name"), mcp.Required()),
		mcp.WithString("vm_id", mcp.Description("VM ID or name to detach from (optional with one attachment)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DetachDriveFromVM(ctx, id, req.GetString("vm_id", "")); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("detached"), nil
	})

	// drive_clone — CSI-shaped clone-from-snapshot operation.
	s.AddTool(mcp.NewTool("drive_clone",
		mcp.WithDescription("Clone an existing drive into a new drive (CSI VolumeSnapshot + PVC dataSource shape). "+
			"Source must be detached, attached read-only, or attached to a stopped VM, unless allow_live is set. mount_path is optional — inherits from source when omitted. "+
			"snapshot_name is optional — when set, the intermediate snapshot is retained. "+
			"Usage: drive_clone(source_volume_ref: \"master\", name: \"work-1\")"),
		mcp.WithString("source_volume_ref", mcp.Description("Source drive ID or name to clone from"), mcp.Required()),
		mcp.WithString("name", mcp.Description("New drive name"), mcp.Required()),
		mcp.WithString("mount_path", mcp.Description("Optional mount path; inherits from source when omitted")),
		mcp.WithString("snapshot_name", mcp.Description("Optional intermediate snapshot name; if set, the snapshot is retained")),
		mcp.WithBoolean("allow_live", mcp.Description("Clone a source attached read-write to a running VM (crash-consistent only)")),
		mcp.WithBoolean("allow_full_copy", mcp.Description("When the source has snapshots, copy all of its data instead of failing (default false: copy-on-write only)")),
		mcp.WithArray("tags", mcp.WithStringItems(), mcp.Description("The new drive's tags; the source's tags are not copied")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		src, errRes := requireString(req, "source_volume_ref")
		if errRes != nil {
			return errRes, nil
		}
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		mountPath := mcp.ParseString(req, "mount_path", "")
		snapName := mcp.ParseString(req, "snapshot_name", "")

		d, err := svc.CloneDrive(ctx, app.CloneDriveParams{
			SourceVolumeRef: src,
			Name:            name,
			MountPath:       mountPath,
			SnapshotName:    snapName,
			AllowLive:       mcp.ParseBoolean(req, "allow_live", false),
			AllowFullCopy:   mcp.ParseBoolean(req, "allow_full_copy", false),
			Tags:            req.GetStringSlice("tags", nil),
		})
		if err != nil {
			return errResult(err)
		}
		// Echo the CSI provenance fields back so the result is
		// self-describing for an MCP caller (e.g., Flow's runtime driver).
		// Provenance is request-scoped only — it is not persisted on
		// domain.Drive.
		out := map[string]any{
			"id":                d.ID,
			"name":              d.Name,
			"size_bytes":        d.SizeBytes,
			"mount_path":        d.MountPath,
			"created_at":        d.CreatedAt,
			"source_volume_ref": src,
		}
		if snapName != "" {
			out["snapshot_name"] = snapName
		}
		return jsonResult(out)
	})
}

// registerDeviceTools registers device_create, device_list, device_get,
// device_delete, device_attach, and device_detach tools.
func registerDeviceTools(s *server.MCPServer, svc *app.VMService) {
	// device_create
	s.AddTool(mcp.NewTool("device_create",
		mcp.WithDescription("Register a new host device mapping. Usage: device_create(name: \"gpu\", host_path: \"/dev/dri/renderD128\", container_path: \"/dev/dri/renderD128\", permissions: \"rw\")"),
		mcp.WithString("name", mcp.Description("Device mapping name"), mcp.Required()),
		mcp.WithString("host_path", mcp.Description("Host device path (e.g. /dev/dri/renderD128)"), mcp.Required()),
		mcp.WithString("container_path", mcp.Description("Path inside the container"), mcp.Required()),
		mcp.WithString("permissions", mcp.Description("Device permissions: combination of r, w, m"), mcp.Required()),
		mcp.WithNumber("gid", mcp.Description("GID for device node inside container (0 = root)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		hostPath, errRes := requireString(req, "host_path")
		if errRes != nil {
			return errRes, nil
		}
		containerPath, errRes := requireString(req, "container_path")
		if errRes != nil {
			return errRes, nil
		}
		permissions, errRes := requireString(req, "permissions")
		if errRes != nil {
			return errRes, nil
		}

		gid := mcp.ParseUInt32(req, "gid", 0)

		device, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{
			Name:          name,
			HostPath:      hostPath,
			ContainerPath: containerPath,
			Permissions:   permissions,
			GID:           gid,
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(device)
	})

	// device_list
	s.AddTool(mcp.NewTool("device_list",
		mcp.WithDescription("List all registered devices"),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		devices, err := svc.ListDevices(ctx)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(devices)
	})

	// device_get
	s.AddTool(mcp.NewTool("device_get",
		mcp.WithDescription("Get a device by ID or name. Usage: device_get(id: \"gpu\")"),
		mcp.WithString("id", mcp.Description("Device ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		device, err := svc.GetDevice(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(device)
	})

	// device_delete
	s.AddTool(mcp.NewTool("device_delete",
		mcp.WithDescription("Delete a device (must be detached). Usage: device_delete(id: \"gpu\")"),
		mcp.WithString("id", mcp.Description("Device ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteDevice(ctx, id); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("deleted"), nil
	})

	// device_attach
	s.AddTool(mcp.NewTool("device_attach",
		mcp.WithDescription("Attach a device to a stopped VM. Usage: device_attach(id: \"gpu\", vm_id: \"myvm\")"),
		mcp.WithString("id", mcp.Description("Device ID or name"), mcp.Required()),
		mcp.WithString("vm_id", mcp.Description("VM ID or name to attach to"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		vmID, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.AttachDevice(ctx, id, vmID); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("attached"), nil
	})

	// device_detach
	s.AddTool(mcp.NewTool("device_detach",
		mcp.WithDescription("Detach a device from its VM. Usage: device_detach(id: \"gpu\")"),
		mcp.WithString("id", mcp.Description("Device ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DetachDevice(ctx, id); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("detached"), nil
	})
}

// registerTemplateTools registers template_create, template_list, template_get,
// template_update, and template_delete tools.
func registerTemplateTools(s *server.MCPServer, svc *app.VMService) {
	// template_create
	s.AddTool(mcp.NewTool("template_create",
		mcp.WithDescription("Create a provisioning template. Usage: template_create(name: \"alpine\", distro: \"alpine\", script: \"#!/bin/sh\\n...\")"),
		mcp.WithString("name", mcp.Description("Template name"), mcp.Required()),
		mcp.WithString("distro", mcp.Description("Distro identifier (matches /etc/os-release ID)"), mcp.Required()),
		mcp.WithString("script", mcp.Description("Provisioning script content"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		distro, errRes := requireString(req, "distro")
		if errRes != nil {
			return errRes, nil
		}
		script, errRes := requireString(req, "script")
		if errRes != nil {
			return errRes, nil
		}

		tmpl, err := svc.CreateTemplate(ctx, domain.CreateTemplateParams{
			Name:   name,
			Distro: distro,
			Script: script,
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(tmpl)
	})

	// template_list
	s.AddTool(mcp.NewTool("template_list",
		mcp.WithDescription("List all templates"),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		templates, err := svc.ListTemplates(ctx)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(templates)
	})

	// template_get
	s.AddTool(mcp.NewTool("template_get",
		mcp.WithDescription("Get template by ID or name. Usage: template_get(ref: \"alpine\")"),
		mcp.WithString("ref", mcp.Description("Template ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ref, errRes := requireString(req, "ref")
		if errRes != nil {
			return errRes, nil
		}
		tmpl, err := svc.GetTemplate(ctx, ref)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(tmpl)
	})

	// template_update
	s.AddTool(mcp.NewTool("template_update",
		mcp.WithDescription("Update a template. Usage: template_update(ref: \"alpine\", script: \"#!/bin/sh\\n...\")"),
		mcp.WithString("ref", mcp.Description("Template ID or name"), mcp.Required()),
		mcp.WithString("name", mcp.Description("New template name")),
		mcp.WithString("distro", mcp.Description("New distro identifier")),
		mcp.WithString("script", mcp.Description("New provisioning script content")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ref, errRes := requireString(req, "ref")
		if errRes != nil {
			return errRes, nil
		}

		params := domain.CreateTemplateParams{
			Name:   mcp.ParseString(req, "name", ""),
			Distro: mcp.ParseString(req, "distro", ""),
			Script: mcp.ParseString(req, "script", ""),
		}

		tmpl, err := svc.UpdateTemplate(ctx, ref, params)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(tmpl)
	})

	// template_delete
	s.AddTool(mcp.NewTool("template_delete",
		mcp.WithDescription("Delete a template. Usage: template_delete(ref: \"alpine\")"),
		mcp.WithString("ref", mcp.Description("Template ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ref, errRes := requireString(req, "ref")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteTemplate(ctx, ref); err != nil {
			return errResult(err)
		}
		return mcp.NewToolResultText("deleted"), nil
	})
}

// parseByteSize parses a human-readable byte size string into int64.
func parseByteSize(s string) (int64, error) {
	n, err := bytesize.Parse(s)
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

func registerSnapshotTools(s *server.MCPServer, svc *app.VMService) {
	s.AddTool(mcp.NewTool("snapshot_create",
		mcp.WithDescription("Create a point-in-time snapshot of a stopped VM. Usage: snapshot_create(vm_id: \"myvm\", name: \"before-upgrade\")"),
		mcp.WithString("vm_id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("name", mcp.Description("Snapshot name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		vmRef, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		snap, err := svc.CreateSnapshot(ctx, vmRef, name)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(snap)
	})

	s.AddTool(mcp.NewTool("snapshot_list",
		mcp.WithDescription("List snapshots for a VM. Usage: snapshot_list(vm_id: \"myvm\")"),
		mcp.WithString("vm_id", mcp.Description("VM ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		vmRef, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		snaps, err := svc.ListSnapshots(ctx, vmRef)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(snaps)
	})

	s.AddTool(mcp.NewTool("snapshot_delete",
		mcp.WithDescription("Delete a VM snapshot. Usage: snapshot_delete(vm_id: \"myvm\", id: \"before-upgrade\")"),
		mcp.WithString("vm_id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("id", mcp.Description("Snapshot ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		vmRef, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		snapRef, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteSnapshot(ctx, vmRef, snapRef); err != nil {
			return errResult(err)
		}
		return jsonResult(map[string]string{"status": "deleted"})
	})

	s.AddTool(mcp.NewTool("snapshot_restore",
		mcp.WithDescription("Restore a stopped VM to a previous snapshot. Usage: snapshot_restore(vm_id: \"myvm\", id: \"before-upgrade\")"),
		mcp.WithString("vm_id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("id", mcp.Description("Snapshot ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		vmRef, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		snapRef, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.RestoreSnapshot(ctx, vmRef, snapRef); err != nil {
			return errResult(err)
		}
		return jsonResult(map[string]string{"status": "restored"})
	})

	s.AddTool(mcp.NewTool("snapshot_clone",
		mcp.WithDescription("Clone a VM from a snapshot. Usage: snapshot_clone(vm_id: \"myvm\", id: \"before-upgrade\", name: \"myvm-clone\")"),
		mcp.WithString("vm_id", mcp.Description("VM ID or name"), mcp.Required()),
		mcp.WithString("id", mcp.Description("Snapshot ID or name"), mcp.Required()),
		mcp.WithString("name", mcp.Description("Name for the new VM"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		vmRef, errRes := requireString(req, "vm_id")
		if errRes != nil {
			return errRes, nil
		}
		snapRef, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		vm, err := svc.CloneSnapshot(ctx, vmRef, snapRef, name)
		if err != nil {
			return errResult(err)
		}
		return vmResult(vm)
	})
}

// registerHealthTools registers the health tool.
func registerHealthTools(s *server.MCPServer, health *app.HealthService) {
	s.AddTool(mcp.NewTool("health",
		mcp.WithDescription("Get Nexus health status"),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		report := health.Status()
		return jsonResult(report)
	})
}

func registerNetworkTools(s *server.MCPServer, svc *app.VMService) {
	s.AddTool(mcp.NewTool("network_list",
		mcp.WithDescription("List virtual networks / VPCs"),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		nets, err := svc.ListNetworks(ctx)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(nets)
	})

	s.AddTool(mcp.NewTool("network_get",
		mcp.WithDescription("Get a virtual network by ID or name"),
		mcp.WithString("id", mcp.Description("Network ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		n, err := svc.GetNetwork(ctx, id)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(n)
	})

	s.AddTool(mcp.NewTool("network_create",
		mcp.WithDescription("Create a virtual network / VPC"),
		mcp.WithString("name", mcp.Description("Network name"), mcp.Required()),
		mcp.WithString("cidr", mcp.Description("IPv4 CIDR block (e.g. 10.89.1.0/24)"), mcp.Required()),
		mcp.WithString("bridge_name", mcp.Description("Optional Linux bridge name (<= 15 chars)")),
		mcp.WithString("isolation", mcp.Description("Isolation mode: none, vpc (default), strict, or sandbox")),
		mcp.WithBoolean("vpn_expose", mcp.Description("Expose CIDR via configured VPN provider")),
		mcp.WithString("firewall_rules", mcp.Description("Optional JSON array of FirewallRule objects")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name, errRes := requireString(req, "name")
		if errRes != nil {
			return errRes, nil
		}
		cidr, errRes := requireString(req, "cidr")
		if errRes != nil {
			return errRes, nil
		}
		var rules []domain.FirewallRule
		if rulesRaw := mcp.ParseString(req, "firewall_rules", ""); rulesRaw != "" {
			if err := json.Unmarshal([]byte(rulesRaw), &rules); err != nil {
				return errResult(fmt.Errorf("firewall_rules must be a JSON array: %w", err))
			}
		}
		n, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
			Name:          name,
			CIDR:          cidr,
			BridgeName:    mcp.ParseString(req, "bridge_name", ""),
			Isolation:     domain.NetworkIsolationMode(mcp.ParseString(req, "isolation", "")),
			VPNExpose:     mcp.ParseBoolean(req, "vpn_expose", false),
			FirewallRules: rules,
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(n)
	})

	s.AddTool(mcp.NewTool("network_update_policy",
		mcp.WithDescription("Update isolation mode, VPN exposure, and firewall rules for a virtual network"),
		mcp.WithString("id", mcp.Description("Network ID or name"), mcp.Required()),
		mcp.WithString("isolation", mcp.Description("Isolation mode: none, vpc, strict, or sandbox")),
		mcp.WithBoolean("vpn_expose", mcp.Description("Expose CIDR via configured VPN provider")),
		mcp.WithString("firewall_rules", mcp.Description("Optional JSON array of FirewallRule objects")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		var rules []domain.FirewallRule
		if rulesRaw := mcp.ParseString(req, "firewall_rules", ""); rulesRaw != "" {
			if err := json.Unmarshal([]byte(rulesRaw), &rules); err != nil {
				return errResult(fmt.Errorf("firewall_rules must be a JSON array: %w", err))
			}
		}
		n, err := svc.UpdateNetworkPolicy(ctx, id, domain.UpdateNetworkPolicyParams{
			Isolation:     domain.NetworkIsolationMode(mcp.ParseString(req, "isolation", "")),
			VPNExpose:     mcp.ParseBoolean(req, "vpn_expose", false),
			FirewallRules: rules,
		})
		if err != nil {
			return errResult(err)
		}
		return jsonResult(n)
	})

	s.AddTool(mcp.NewTool("network_delete",
		mcp.WithDescription("Delete a virtual network"),
		mcp.WithString("id", mcp.Description("Network ID or name"), mcp.Required()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, errRes := requireString(req, "id")
		if errRes != nil {
			return errRes, nil
		}
		if err := svc.DeleteNetwork(ctx, id); err != nil {
			return errResult(err)
		}
		return jsonResult(map[string]string{"status": "deleted"})
	})

	s.AddTool(mcp.NewTool("vpn_status",
		mcp.WithDescription("Get configured VPN provider status and advertised routes"),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		st, err := svc.VPNStatus(ctx)
		if err != nil {
			return errResult(err)
		}
		return jsonResult(st)
	})
}

func plainVM(fn func(context.Context, string) (*domain.VM, error)) func(context.Context, string, mcp.CallToolRequest) (*domain.VM, error) {
	return func(ctx context.Context, id string, _ mcp.CallToolRequest) (*domain.VM, error) { return fn(ctx, id) }
}

func withHold(fn func(context.Context, string, app.HoldOptions) (*domain.VM, error)) func(context.Context, string, mcp.CallToolRequest) (*domain.VM, error) {
	return func(ctx context.Context, id string, req mcp.CallToolRequest) (*domain.VM, error) {
		args := req.GetArguments()
		var o app.HoldOptions
		o.ID, _ = args["hold_id"].(string)
		o.Reason, _ = args["reason"].(string)
		return fn(ctx, id, o)
	}
}
