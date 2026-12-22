// SPDX-License-Identifier: Apache-2.0

// Package vmmetrics exports the health and automatic restarts of VMs, their
// counts by state, their declared and reserved memory, and the host's /dev/shm to Prometheus.
package vmmetrics

import (
	"context"
	"time"

	"github.com/charmbracelet/log"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// Source is what the metrics are read from at each scrape.
type Source interface {
	ListVMs(ctx context.Context, filter domain.VMFilter) ([]*domain.VM, error)
	VMRestartCounts(id string) app.RestartCounts
}

var (
	labels = []string{"vm_id", "vm"}

	healthDesc = prometheus.NewDesc("nexus_vm_health",
		"1 for the state of a running VM's health check: starting, healthy, unhealthy, or error when the check could not be carried out. Absent without a health check.",
		append(labels[:2:2], "state"), nil)
	gaveUpDesc = prometheus.NewDesc("nexus_vm_gave_up",
		"1 when the VM is no longer restarted automatically, by cause: health (max_restarts of its health check) or exits (restart_max_tries). Absent without that limit.",
		append(labels[:2:2], "cause"), nil)
	restartsDesc = prometheus.NewDesc("nexus_vm_restarts_total",
		"Automatic restarts of the VM since the daemon started, by cause: health or exits.",
		append(labels[:2:2], "cause"), nil)

	shmTotalDesc = prometheus.NewDesc("nexus_shm_bytes_total",
		"Size of /dev/shm, which backs Kata VMs' guest memory.", nil, nil)
	shmUsedDesc = prometheus.NewDesc("nexus_shm_bytes_used",
		"Bytes used in /dev/shm.", nil, nil)
	shmAvailDesc = prometheus.NewDesc("nexus_shm_bytes_available",
		"Bytes available in /dev/shm.", nil, nil)
	allocatedDesc = prometheus.NewDesc("nexus_vm_allocated_memory_bytes",
		"Declared memory of the running VMs by runtime handler.", []string{"runtime"}, nil)
	reservedDesc = prometheus.NewDesc("nexus_vm_reserved_memory_bytes",
		"Declared memory of the VMs that aren't running and are tagged reserve-memory, which stays reserved for their restart, by runtime handler.",
		[]string{"runtime"}, nil)
	vmsDesc = prometheus.NewDesc("nexus_vms_total",
		"Number of VMs by runtime handler and state.", []string{"runtime", "state"}, nil)
	drainingDesc = prometheus.NewDesc("nexus_vm_draining",
		"1 while the VM is being stopped and drains until its deadline. Absent otherwise.", labels, nil)
)

// Collector produces the series of one scrape.
type Collector struct {
	src Source
	shm domain.HostMemoryProbe
}

// Option configures a Collector.
type Option func(*Collector)

// WithHostMemory adds the /dev/shm series read from probe.
func WithHostMemory(probe domain.HostMemoryProbe) Option {
	return func(c *Collector) { c.shm = probe }
}

// New returns a collector that reads from src.
func New(src Source, opts ...Option) *Collector {
	c := &Collector{src: src}
	for _, o := range opts {
		o(c)
	}
	return c
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- healthDesc
	ch <- gaveUpDesc
	ch <- restartsDesc
	ch <- allocatedDesc
	ch <- reservedDesc
	ch <- vmsDesc
	ch <- drainingDesc
	if c.shm != nil {
		ch <- shmTotalDesc
		ch <- shmUsedDesc
		ch <- shmAvailDesc
	}
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c.shm != nil {
		if shm, err := c.shm.Shm(ctx); err != nil {
			log.Debug("vm metrics: read /dev/shm", "err", err)
		} else {
			ch <- prometheus.MustNewConstMetric(shmTotalDesc, prometheus.GaugeValue, float64(shm.TotalBytes))
			ch <- prometheus.MustNewConstMetric(shmUsedDesc, prometheus.GaugeValue, float64(shm.UsedBytes))
			ch <- prometheus.MustNewConstMetric(shmAvailDesc, prometheus.GaugeValue, float64(shm.AvailableBytes))
		}
	}
	vms, err := c.src.ListVMs(ctx, domain.VMFilter{})
	if err != nil {
		log.Warn("vm metrics: list vms", "err", err)
		return
	}
	gaveUp := func(vm *domain.VM, cause string, yes bool) {
		v := 0.0
		if yes {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(gaveUpDesc, prometheus.GaugeValue, v, vm.ID, vm.Name, cause)
	}
	type rtState struct{ runtime, state string }
	allocated := make(map[string]float64)
	reserved := make(map[string]float64)
	counts := make(map[rtState]float64)
	for _, vm := range vms {
		counts[rtState{vm.Runtime, string(vm.State)}]++
		if vm.MemoryMiB > 0 {
			mem := float64(domain.MemoryBytes(vm.MemoryMiB))
			if vm.State == domain.VMStateRunning {
				allocated[vm.Runtime] += mem
			} else if domain.HasTag(vm.Tags, domain.TagReserveMemory) {
				reserved[vm.Runtime] += mem
			}
		}
		if vm.DrainDeadline != nil {
			ch <- prometheus.MustNewConstMetric(drainingDesc, prometheus.GaugeValue, 1, vm.ID, vm.Name)
		}
		if st := vm.HealthState(); st != "" {
			ch <- prometheus.MustNewConstMetric(healthDesc, prometheus.GaugeValue, 1, vm.ID, vm.Name, string(st))
		}
		n := c.src.VMRestartCounts(vm.ID)
		if vm.HealthCheck != nil {
			gaveUp(vm, "health", vm.Health.GaveUp)
		}
		if vm.HealthCheck != nil || n.Health > 0 {
			ch <- prometheus.MustNewConstMetric(restartsDesc, prometheus.CounterValue, float64(n.Health), vm.ID, vm.Name, "health")
		}
		if vm.RestartMaxTries > 0 {
			gaveUp(vm, "exits", vm.RestartGaveUp)
		}
		if vm.RestartPolicy == domain.RestartPolicyAlways || n.Exit > 0 {
			ch <- prometheus.MustNewConstMetric(restartsDesc, prometheus.CounterValue, float64(n.Exit), vm.ID, vm.Name, "exits")
		}
	}
	for rt, v := range allocated {
		ch <- prometheus.MustNewConstMetric(allocatedDesc, prometheus.GaugeValue, v, rt)
	}
	for rt, v := range reserved {
		ch <- prometheus.MustNewConstMetric(reservedDesc, prometheus.GaugeValue, v, rt)
	}
	for k, n := range counts {
		ch <- prometheus.MustNewConstMetric(vmsDesc, prometheus.GaugeValue, n, k.runtime, k.state)
	}
}
