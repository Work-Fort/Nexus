// SPDX-License-Identifier: Apache-2.0
package vmmetrics_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/vmmetrics"
)

type source struct {
	vms    []*domain.VM
	counts map[string]app.RestartCounts
	err    error
}

func (s source) ListVMs(context.Context, domain.VMFilter) ([]*domain.VM, error) { return s.vms, s.err }
func (s source) VMRestartCounts(id string) app.RestartCounts                    { return s.counts[id] }

func TestCollector(t *testing.T) {
	check := &domain.HealthCheck{Command: []string{"true"}}
	src := source{
		vms: []*domain.VM{
			{ID: "1", Name: "plain", State: domain.VMStateRunning},
			{ID: "2", Name: "bad", State: domain.VMStateRunning, HealthCheck: check,
				Health: domain.HealthStatus{State: domain.HealthStateUnhealthy, GaveUp: true}},
			{ID: "3", Name: "off", State: domain.VMStateStopped, HealthCheck: check,
				RestartPolicy: domain.RestartPolicyAlways, RestartMaxTries: 2, RestartGaveUp: true},
		},
		counts: map[string]app.RestartCounts{"2": {Health: 3}, "3": {Exit: 2}},
	}
	lines := []string{
		`nexus_vm_gave_up{cause="health",vm="bad",vm_id="2"} 1`,
		`nexus_vm_gave_up{cause="health",vm="off",vm_id="3"} 0`,
		`nexus_vm_gave_up{cause="exits",vm="off",vm_id="3"} 1`,
		`nexus_vm_health{state="unhealthy",vm="bad",vm_id="2"} 1`,
		`nexus_vm_restarts_total{cause="health",vm="bad",vm_id="2"} 3`,
		`nexus_vm_restarts_total{cause="health",vm="off",vm_id="3"} 0`,
		`nexus_vm_restarts_total{cause="exits",vm="off",vm_id="3"} 2`,
	}
	out := scrape(t, src)
	if n := strings.Count(out, "\nnexus_vm_"); n != len(lines) {
		t.Errorf("%d series, want %d", n, len(lines))
	}
	for _, l := range lines {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s in\n%s", l, out)
		}
	}
	if out := scrape(t, source{err: errors.New("down")}); strings.Contains(out, "nexus_vm_") {
		t.Errorf("series without a store: %s", out)
	}
}

type shmProbe struct {
	shm domain.ShmInfo
	err error
}

func (p shmProbe) Shm(context.Context) (domain.ShmInfo, error) { return p.shm, p.err }
func (shmProbe) HostMem(context.Context) (domain.HostMemInfo, error) {
	return domain.HostMemInfo{}, nil
}

func TestMemoryGauges(t *testing.T) {
	src := source{vms: []*domain.VM{
		{ID: "1", Name: "k1", State: domain.VMStateRunning, Runtime: "io.containerd.kata.v2", MemoryMiB: 4 << 10},
		{ID: "2", Name: "k2", State: domain.VMStateRunning, Runtime: "io.containerd.kata.v2", MemoryMiB: 2 << 10},
		{ID: "3", Name: "r1", State: domain.VMStateRunning, Runtime: "io.containerd.runc.v2", MemoryMiB: 1 << 10},
		{ID: "4", Name: "off", State: domain.VMStateStopped, Runtime: "io.containerd.kata.v2", MemoryMiB: 8 << 10},
		{ID: "5", Name: "nolimit", State: domain.VMStateRunning, Runtime: "io.containerd.runc.v2"},
	}}
	probe := shmProbe{shm: domain.ShmInfo{TotalBytes: 1000, UsedBytes: 300, AvailableBytes: 700}}
	out := scrape(t, src, vmmetrics.WithHostMemory(probe))
	for _, l := range []string{
		`nexus_shm_bytes_total 1000`,
		`nexus_shm_bytes_used 300`,
		`nexus_shm_bytes_available 700`,
		`nexus_vm_allocated_memory_bytes{runtime="io.containerd.kata.v2"} 6.442450944e+09`,
		`nexus_vm_allocated_memory_bytes{runtime="io.containerd.runc.v2"} 1.073741824e+09`,
	} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s in\n%s", l, out)
		}
	}
	if strings.Count(out, "\nnexus_vm_allocated_memory_bytes{") != 2 {
		t.Errorf("want 2 allocated series in\n%s", out)
	}
	if out := scrape(t, src, vmmetrics.WithHostMemory(shmProbe{err: errors.New("missing")})); strings.Contains(out, "nexus_shm_") {
		t.Errorf("shm series without /dev/shm: %s", out)
	}
	if out := scrape(t, src); strings.Contains(out, "nexus_shm_") {
		t.Errorf("shm series without a probe: %s", out)
	}
}

func TestStateReservedAndDraining(t *testing.T) {
	const kata, runc = "io.containerd.kata.v2", "io.containerd.runc.v2"
	deadline := time.Now().Add(time.Minute)
	reserve := []string{domain.TagReserveMemory}
	src := source{vms: []*domain.VM{
		{ID: "1", Name: "k-run", State: domain.VMStateRunning, Runtime: kata, MemoryMiB: 4 << 10, Tags: reserve},
		{ID: "2", Name: "k-drain", State: domain.VMStateRunning, Runtime: kata, MemoryMiB: 2 << 10, DrainDeadline: &deadline},
		{ID: "3", Name: "k-res", State: domain.VMStateStopped, Runtime: kata, MemoryMiB: 8 << 10, Tags: reserve},
		{ID: "4", Name: "k-res-new", State: domain.VMStateCreated, Runtime: kata, MemoryMiB: 1 << 10, Tags: reserve},
		{ID: "5", Name: "k-keep", State: domain.VMStateStopped, Runtime: kata, MemoryMiB: 16 << 10, Tags: []string{domain.TagDoNotReap}},
		{ID: "6", Name: "k-res-nomem", State: domain.VMStateStopped, Runtime: kata, Tags: reserve},
		{ID: "7", Name: "r-run", State: domain.VMStateRunning, Runtime: runc, MemoryMiB: 1 << 10},
		{ID: "8", Name: "r-res", State: domain.VMStateStopped, Runtime: runc, MemoryMiB: 2 << 10, Tags: reserve},
	}}
	out := scrape(t, src)
	want := []string{
		`nexus_vms_total{runtime="io.containerd.kata.v2",state="running"} 2`,
		`nexus_vms_total{runtime="io.containerd.kata.v2",state="stopped"} 3`,
		`nexus_vms_total{runtime="io.containerd.kata.v2",state="created"} 1`,
		`nexus_vms_total{runtime="io.containerd.runc.v2",state="running"} 1`,
		`nexus_vms_total{runtime="io.containerd.runc.v2",state="stopped"} 1`,
		`nexus_vm_reserved_memory_bytes{runtime="io.containerd.kata.v2"} 9.663676416e+09`,
		`nexus_vm_reserved_memory_bytes{runtime="io.containerd.runc.v2"} 2.147483648e+09`,
		`nexus_vm_allocated_memory_bytes{runtime="io.containerd.kata.v2"} 6.442450944e+09`,
		`nexus_vm_allocated_memory_bytes{runtime="io.containerd.runc.v2"} 1.073741824e+09`,
		`nexus_vm_draining{vm="k-drain",vm_id="2"} 1`,
	}
	for _, l := range want {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s in\n%s", l, out)
		}
	}
	for prefix, n := range map[string]int{
		"\nnexus_vms_total{":                5,
		"\nnexus_vm_reserved_memory_bytes{": 2,
		"\nnexus_vm_draining{":              1,
	} {
		if got := strings.Count(out, prefix); got != n {
			t.Errorf("%d %s series, want %d in\n%s", got, prefix[1:], n, out)
		}
	}
	src.vms[1].DrainDeadline = nil
	if out := scrape(t, src); strings.Contains(out, "\nnexus_vm_draining{") {
		t.Errorf("draining series without a drain deadline: %s", out)
	}
}

func scrape(t *testing.T, src source, opts ...vmmetrics.Option) string {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(vmmetrics.New(src, opts...)); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("scrape = %d %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}
