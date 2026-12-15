// SPDX-License-Identifier: Apache-2.0

// Package vmmetrics exports the health and automatic restarts of VMs to
// Prometheus.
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
)

// Collector produces the series of one scrape.
type Collector struct{ src Source }

// New returns a collector that reads from src.
func New(src Source) *Collector { return &Collector{src: src} }

func (*Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- healthDesc
	ch <- gaveUpDesc
	ch <- restartsDesc
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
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
	for _, vm := range vms {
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
}
