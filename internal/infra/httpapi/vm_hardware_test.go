// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

type hwInventory struct{ inv domain.HostInventory }

func (f hwInventory) Probe(context.Context) (domain.HostInventory, error) { return f.inv, nil }

// newHardwareHandler is a handler on a real store with devices, keyed creates
// and a host inventory with a shared GPU and an RDMA device.
func newHardwareHandler(t *testing.T) (http.Handler, *app.VMService) {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc", VMLogDir: t.TempDir()}),
		app.WithDeviceStore(store), app.WithKeyedStore(store))
	svc.SetInventoryProvider(hwInventory{inv: domain.HostInventory{Devices: map[domain.DeviceClass][]domain.HostDevice{
		domain.DeviceClassGPU:  {{Path: "/dev/kfd", Shared: true}, {Path: "/dev/dri/renderD128", Shared: true}},
		domain.DeviceClassRDMA: {{Path: "/dev/infiniband/uverbs0", Shared: true}},
	}}})
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	return httpapi.NewHandler(svc, health), svc
}

type hwVM struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Hardware *struct {
		DeviceClasses []string `json:"device_classes"`
		Resolved      []struct {
			Class  string `json:"class"`
			Shared bool   `json:"shared"`
		} `json:"resolved"`
		Devices []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Class  string `json:"class"`
			Shared bool   `json:"shared"`
		} `json:"devices"`
	} `json:"hardware"`
}

func noHostPaths(t *testing.T, body string) {
	t.Helper()
	for _, bad := range []string{"/dev/", "host_path", "char:"} {
		if strings.Contains(body, bad) {
			t.Fatalf("VM response leaks %q: %s", bad, body)
		}
	}
}

func TestVMHardware_CreateStoppedRunningAndList(t *testing.T) {
	h, _ := newHardwareHandler(t)

	// Unknown and policy-only classes are refused with 400.
	for _, bad := range []string{"tpu", "device"} {
		rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "bad-" + bad, "memory_mib": 512, "device_classes": []string{bad}})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("class %q: status %d: %s", bad, rec.Code, rec.Body)
		}
	}

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "gpu", "memory_mib": 512, "device_classes": []string{"gpu", "rdma", "gpu"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var vm hwVM
	decodeJSON(t, rec, &vm)
	if vm.Hardware == nil || strings.Join(vm.Hardware.DeviceClasses, ",") != "gpu,rdma" || len(vm.Hardware.Resolved) != 0 {
		t.Fatalf("stopped VM hardware = %+v", vm.Hardware)
	}

	plain := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "plain"})
	if plain.Code != http.StatusCreated || strings.Contains(plain.Body.String(), `"hardware"`) {
		t.Fatalf("plain VM: %d %s", plain.Code, plain.Body)
	}

	if rec := doRequest(h, "POST", "/v1/vms/"+vm.ID+"/start", nil); rec.Code >= 300 {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "GET", "/v1/vms/"+vm.ID, nil)
	body := rec.Body.String()
	noHostPaths(t, body)
	decodeJSON(t, rec, &vm)
	if vm.Hardware == nil || len(vm.Hardware.Resolved) != 3 {
		t.Fatalf("running VM hardware = %+v", vm.Hardware)
	}
	for _, r := range vm.Hardware.Resolved {
		if !r.Shared || (r.Class != "gpu" && r.Class != "rdma") {
			t.Fatalf("resolved %+v", r)
		}
	}

	// A running VM's classes can't change.
	if rec := doRequest(h, "PATCH", "/v1/vms/"+vm.ID, map[string]any{"device_classes": []string{"gpu"}}); rec.Code != http.StatusConflict {
		t.Fatalf("patch running: %d %s", rec.Code, rec.Body)
	}

	var all, hw []hwVM
	decodeJSON(t, doRequest(h, "GET", "/v1/vms", nil), &all)
	decodeJSON(t, doRequest(h, "GET", "/v1/vms?hardware=true", nil), &hw)
	if len(all) != 2 || len(hw) != 1 || hw[0].ID != vm.ID {
		t.Fatalf("list all=%d hardware=%+v", len(all), hw)
	}
}

func TestVMHardware_PatchStoppedAndAttachedDevices(t *testing.T) {
	h, _ := newHardwareHandler(t)
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "vm", "memory_mib": 512})
	var vm hwVM
	decodeJSON(t, rec, &vm)

	rec = doRequest(h, "PATCH", "/v1/vms/"+vm.ID, map[string]any{"device_classes": []string{"rdma"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch stopped: %d %s", rec.Code, rec.Body)
	}
	decodeJSON(t, rec, &vm)
	if vm.Hardware == nil || strings.Join(vm.Hardware.DeviceClasses, ",") != "rdma" {
		t.Fatalf("patched hardware = %+v", vm.Hardware)
	}
	if rec := doRequest(h, "PATCH", "/v1/vms/"+vm.ID, map[string]any{"device_classes": []string{"device"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("patch device class: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "PATCH", "/v1/vms/"+vm.ID, map[string]any{"device_classes": []string{}})
	vm = hwVM{}
	decodeJSON(t, rec, &vm)
	if rec.Code != http.StatusOK || vm.Hardware != nil {
		t.Fatalf("clear: %d %+v", rec.Code, vm.Hardware)
	}

	// POST /v1/devices takes shared; the class comes from the host device.
	rec = doRequest(h, "POST", "/v1/devices", map[string]any{"name": "zero", "host_path": "/dev/zero", "container_path": "/dev/z", "permissions": "rw", "shared": true})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device: %d %s", rec.Code, rec.Body)
	}
	var dev struct {
		ID     string `json:"id"`
		Class  string `json:"class"`
		Shared bool   `json:"shared"`
	}
	decodeJSON(t, rec, &dev)
	if !dev.Shared || dev.Class != "device" {
		t.Fatalf("device = %+v", dev)
	}
	// A caller-supplied class is not an input.
	rec = doRequest(h, "POST", "/v1/devices", map[string]any{"name": "zero2", "host_path": "/dev/zero", "container_path": "/dev/z2", "permissions": "rw", "class": "gpu"})
	if rec.Code == http.StatusCreated {
		var d2 struct {
			Class string `json:"class"`
		}
		decodeJSON(t, rec, &d2)
		if d2.Class != "device" {
			t.Fatalf("caller class took effect: %+v", d2)
		}
	}

	if rec := doRequest(h, "POST", "/v1/devices/"+dev.ID+"/attach", map[string]any{"vm_id": vm.ID}); rec.Code >= 300 {
		t.Fatalf("attach: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "GET", "/v1/vms/"+vm.ID, nil)
	noHostPaths(t, rec.Body.String())
	decodeJSON(t, rec, &vm)
	if vm.Hardware == nil || len(vm.Hardware.DeviceClasses) != 0 || len(vm.Hardware.Devices) != 1 ||
		vm.Hardware.Devices[0].ID != dev.ID || vm.Hardware.Devices[0].Class != "device" || !vm.Hardware.Devices[0].Shared {
		t.Fatalf("attached-only hardware = %+v", vm.Hardware)
	}
	var hw []hwVM
	decodeJSON(t, doRequest(h, "GET", "/v1/vms?hardware=true", nil), &hw)
	if len(hw) != 1 {
		t.Fatalf("hardware list = %+v", hw)
	}
}

func TestVMHardware_KeyedCreateReplay(t *testing.T) {
	h, svc := newHardwareHandler(t)
	body := func(classes ...string) map[string]any {
		return map[string]any{"name": "k", "memory_mib": 512, "idempotency_key": "key-1", "device_classes": classes}
	}
	rec := doRequest(h, "POST", "/v1/keyed/vms", body("gpu", "rdma"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("keyed create: %d %s", rec.Code, rec.Body)
	}
	// The same classes, duplicated, replay the first VM.
	rec = doRequest(h, "POST", "/v1/keyed/vms", body("gpu", "rdma", "gpu"))
	if rec.Code >= 300 {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"device_classes":["gpu","rdma"]`) {
		t.Fatalf("replay body: %s", rec.Body)
	}
	// The same classes in another order conflict: order is kept.
	rec = doRequest(h, "POST", "/v1/keyed/vms", body("rdma", "gpu"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("reordered classes: %d %s", rec.Code, rec.Body)
	}
	// Other classes conflict, and the first VM is kept.
	rec = doRequest(h, "POST", "/v1/keyed/vms", body("npu"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("different classes: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "POST", "/v1/keyed/vms", body("tpu")); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown class: %d %s", rec.Code, rec.Body)
	}
	vms, err := svc.ListVMs(context.Background(), domain.VMFilter{})
	if err != nil || len(vms) != 1 || len(vms[0].DeviceClasses) != 2 {
		t.Fatalf("VMs after conflict: %v %+v", err, vms)
	}
}
