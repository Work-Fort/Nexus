// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

func TestHardwareSummary(t *testing.T) {
	for _, tc := range []struct {
		hw   *client.VMHardware
		want string
	}{
		{nil, "-"},
		{&client.VMHardware{DeviceClasses: []string{"gpu", "rdma"}, Devices: []client.VMHardwareDevice{{ID: "d1"}}}, "gpu,rdma +1 dev"},
		{&client.VMHardware{DeviceClasses: []string{}, Devices: []client.VMHardwareDevice{{ID: "d1"}, {ID: "d2"}}}, "+2 dev"},
		{&client.VMHardware{DeviceClasses: []string{"npu"}}, "npu"},
	} {
		if got := hardwareSummary(tc.hw); got != tc.want {
			t.Errorf("hardwareSummary(%+v) = %q, want %q", tc.hw, got, tc.want)
		}
	}
}

func TestPrintVMDetail_Hardware(t *testing.T) {
	var buf bytes.Buffer
	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	printVMDetail(w, &client.VM{ID: "vm-1", Name: "gpu", Hardware: &client.VMHardware{
		DeviceClasses: []string{"gpu"},
		Resolved:      []client.VMResolvedDevice{{Class: "gpu", Shared: true}},
		Devices:       []client.VMHardwareDevice{{ID: "dev-1", Name: "cam0", Class: "device"}},
	}})
	w.Flush()
	out := buf.String()
	for _, want := range []string{"Hardware:", "Device classes:", "gpu (shared)", "cam0 (dev-1) device"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/dev/") {
		t.Errorf("host path in output:\n%s", out)
	}
}

func TestHardwareCommands(t *testing.T) {
	var reqs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reqs = append(reqs, r.Method+" "+r.URL.RequestURI()+" "+strings.TrimSpace(string(b)))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vms":
			_, _ = io.WriteString(w, `[{"id":"vm-1","name":"gpu","state":"stopped","hardware":{"device_classes":["gpu","rdma"],"devices":[{"id":"d","name":"n","class":"device","shared":false}]}}]`)
		case r.URL.Path == "/v1/devices":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"dev-1","name":"render","shared":true,"class":"gpu"}`)
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"vm-1","name":"gpu"}`)
		default:
			_, _ = io.WriteString(w, `{"id":"vm-1","name":"gpu"}`)
		}
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"vm", []string{"create", "gpu", "--memory", "1G", "--device-class", "gpu", "--device-class", "rdma"}, `"device_classes":["gpu","rdma"]`},
		{"vm", []string{"set-device-classes", "gpu", "gpu,npu"}, `PATCH /v1/vms/gpu {"device_classes":["gpu","npu"]}`},
		{"vm", []string{"set-device-classes", "gpu", "none"}, `PATCH /v1/vms/gpu {"device_classes":[]}`},
		{"vm", []string{"list", "--hardware"}, "GET /v1/vms?hardware=true"},
		{"vm", []string{"inspect", "gpu"}, "GET /v1/vms/gpu"},
		{"device", []string{"create", "render", "--host-path", "/dev/dri/renderD128", "--container-path", "/dev/dri/renderD128", "--permissions", "rw", "--shared"}, `"shared":true`},
	} {
		reqs = nil
		rt := &Runtime{Addr: srv.URL, JSON: true}
		var c *cobra.Command
		for _, cc := range NewCommands(rt) {
			if cc.Name() == tc.cmd {
				c = cc
			}
		}
		c.SetArgs(tc.args)
		if err := c.Execute(); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if len(reqs) == 0 || !strings.Contains(reqs[len(reqs)-1], tc.want) {
			t.Errorf("%v: requests %q, want %q", tc.args, reqs, tc.want)
		}
	}
}
