// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type fakeInventory struct {
	inv rootdomain.HostInventory
	err error
}

func (f fakeInventory) Probe(_ context.Context) (rootdomain.HostInventory, error) {
	return f.inv, f.err
}

func buildServiceWithInventory(e *env, inv rootdomain.InventoryProvider) *service.Service {
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: e.logs}, nil))
	svc, _ := service.New(e.cfg, service.Deps{
		Store:     e.store,
		Machine:   e.mach,
		GPU:       e.gpu,
		Server:    gufo.New(e.cfg.Policy.ServerBaseURL, "/health"),
		Notifier:  e.note,
		Steps:     steprun.Runner{},
		Spans:     results.Reader{},
		Log:       log,
		Inventory: inv,
	})
	return svc
}

func TestQueueAndSubmit_HostInventory(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()

	svc := buildServiceWithInventory(e, fakeInventory{
		inv: rootdomain.HostInventory{
			Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
				rootdomain.DeviceClassGPU:  {{Path: "/dev/kfd"}, {Path: "/dev/dri/renderD128"}},
				rootdomain.DeviceClassRDMA: {{Path: "/dev/infiniband/uverbs0"}},
			},
			Capabilities: map[string]bool{
				"amdgpu":   true,
				"rdma_ucm": true,
				"disabled": false,
			},
		},
	})

	q, err := svc.Queue(ctx)
	if err != nil {
		t.Fatalf("Queue: %v", err)
	}
	if len(q.HostDevices[rootdomain.DeviceClassGPU]) != 2 || q.HostDevices[rootdomain.DeviceClassGPU][0] != "/dev/dri/renderD128" {
		t.Errorf("HostDevices[gpu] = %v, want sorted [/dev/dri/renderD128 /dev/kfd]", q.HostDevices[rootdomain.DeviceClassGPU])
	}
	if len(q.HostDevices[rootdomain.DeviceClassRDMA]) != 1 || q.HostDevices[rootdomain.DeviceClassRDMA][0] != "/dev/infiniband/uverbs0" {
		t.Errorf("HostDevices[rdma] = %v, want [/dev/infiniband/uverbs0]", q.HostDevices[rootdomain.DeviceClassRDMA])
	}
	if _, hasNPU := q.HostDevices[rootdomain.DeviceClassNPU]; hasNPU {
		t.Errorf("unexpected implicit npu entry: %v", q.HostDevices[rootdomain.DeviceClassNPU])
	}
	if len(q.HostCapabilities) != 2 || q.HostCapabilities[0] != "amdgpu" || q.HostCapabilities[1] != "rdma_ucm" {
		t.Errorf("HostCapabilities = %v, want [amdgpu rdma_ucm]", q.HostCapabilities)
	}

	// Satisfied hardware requirements should submit cleanly.
	okJob := `{
		"owner": "alice",
		"device_classes": ["gpu", "rdma"],
		"capabilities": ["amdgpu"],
		"steps": [{"tool": "fake", "args": ["exp1"]}]
	}`
	if _, err := svc.Submit(ctx, []byte(okJob)); err != nil {
		t.Fatalf("Submit satisfied hardware job: %v", err)
	}

	// Unsatisfied NPU request must be rejected.
	noNPU := `{
		"owner": "alice",
		"device_classes": ["npu"],
		"steps": [{"tool": "fake", "args": ["exp1"]}]
	}`
	if _, err := svc.Submit(ctx, []byte(noNPU)); err == nil || !strings.Contains(err.Error(), "lacks required npu device") {
		t.Fatalf("expected npu validation error, got %v", err)
	}

	// Unsatisfied capability must be rejected.
	noCap := `{
		"owner": "alice",
		"capabilities": ["amdxdna"],
		"steps": [{"tool": "fake", "args": ["exp1"]}]
	}`
	if _, err := svc.Submit(ctx, []byte(noCap)); err == nil || !strings.Contains(err.Error(), `lacks required capability "amdxdna"`) {
		t.Fatalf("expected capability validation error, got %v", err)
	}

	// Nil inventory rejects hardware-gated jobs instead of silently succeeding.
	nilInvSvc := buildServiceWithInventory(e, nil)
	if _, err := nilInvSvc.Validate(ctx, []byte(okJob)); err == nil || !strings.Contains(err.Error(), "host inventory is unavailable") {
		t.Fatalf("expected unavailable inventory error, got %v", err)
	}

	// Probe failure returns ValidationError.
	errInvSvc := buildServiceWithInventory(e, fakeInventory{err: errors.New("sysfs read failed")})
	if _, err := errInvSvc.Validate(ctx, []byte(okJob)); err == nil || !strings.Contains(err.Error(), "host inventory probe failed") {
		t.Fatalf("expected probe failure error, got %v", err)
	}
}

func TestQueueAndClaims_AutoLabelsAndOverride(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.MachineLabels = map[string]string{
		"role":       "worker",
		"gpu.vendor": "custom-nvidia",
	}
	ctx := context.Background()

	svc := buildServiceWithInventory(e, fakeInventory{
		inv: rootdomain.HostInventory{
			Labels: map[string]string{
				"gpu":        "true",
				"gpu.vendor": "nvidia",
				"gpu.nvidia": "true",
				"gpu.cuda":   "true",
				"cdi":        "true",
			},
		},
	})

	q, err := svc.Queue(ctx)
	if err != nil {
		t.Fatalf("Queue: %v", err)
	}
	if q.Labels["role"] != "worker" || q.Labels["gpu.cuda"] != "true" || q.Labels["gpu.vendor"] != "custom-nvidia" {
		t.Errorf("unexpected merged Queue labels: %+v", q.Labels)
	}

	claims, err := svc.Claims(ctx, nil)
	if err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims.Labels["role"] != "worker" || claims.Labels["gpu.cuda"] != "true" || claims.Labels["gpu.vendor"] != "custom-nvidia" {
		t.Errorf("unexpected merged Claims labels: %+v", claims.Labels)
	}
	if err := labels.Set(q.Labels).Validate(); err != nil {
		t.Fatalf("invalid merged Queue labels: %v", err)
	}
}
