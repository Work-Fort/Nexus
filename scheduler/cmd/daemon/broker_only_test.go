// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/brokernet"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

func brokerOnlyConfig(local bool) *config.Config {
	cfg := &config.Config{LocalWorkloads: &local}
	cfg.Cloud.Accounts = map[string]*config.CloudAccountConfig{"main": {Provider: "aws", Region: "r", CredentialsFile: "/x"}}
	return cfg
}

func TestApplyCloudBrokerBrokerOnlyStartsWithoutMetadataBlock(t *testing.T) {
	old := brokerBypassListers
	t.Cleanup(func() { brokerBypassListers = old })
	brokerBypassListers = func() (rootdomain.BypassNetworkLister, *brokernet.PodmanLister) {
		t.Fatal("a broker-only node must not check bypass networks")
		return nil, nil
	}
	router := rootdomain.NewRuntimeRouter(nil)
	if err := applyCloudBroker(context.Background(), Options{}, brokerOnlyConfig(false), router); err != nil {
		t.Fatalf("broker-only node without metadata block: %v", err)
	}
	if !router.CloudBroker() || router.LocalWorkloads() {
		t.Fatalf("broker=%v local=%v", router.CloudBroker(), router.LocalWorkloads())
	}
	img := "docker.io/library/busybox@sha256:" + strings.Repeat("a", 64)
	for _, kind := range []rootdomain.RuntimeKind{rootdomain.RuntimePodman, rootdomain.RuntimeContainerd} {
		_, err := router.Run(context.Background(), rootdomain.WorkloadSpec{ID: "w", Image: img, Runtime: kind})
		if !errors.Is(err, rootdomain.ErrLocalWorkloadsDisabled) {
			t.Fatalf("%s workload on broker-only node: %v", kind, err)
		}
	}
}

func TestApplyCloudBrokerLocalWorkloadsStillNeedsMetadataBlock(t *testing.T) {
	router := rootdomain.NewRuntimeRouter(nil)
	err := applyCloudBroker(context.Background(), Options{}, brokerOnlyConfig(true), router)
	if !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("broker with local workloads and no metadata block must refuse start: %v", err)
	}
	if !router.LocalWorkloads() {
		t.Fatal("local workloads refused on a broker that allows them")
	}
}

func TestApplyCloudBrokerNoLocalWithoutAccount(t *testing.T) {
	off := false
	router := rootdomain.NewRuntimeRouter(nil)
	if err := applyCloudBroker(context.Background(), Options{}, &config.Config{LocalWorkloads: &off}, router); err != nil {
		t.Fatal(err)
	}
	if router.LocalWorkloads() || router.CloudBroker() {
		t.Fatalf("local=%v broker=%v", router.LocalWorkloads(), router.CloudBroker())
	}
}

func TestApplyCloudBrokerBrokerOnlyRefusesRDMA(t *testing.T) {
	cfg := brokerOnlyConfig(false)
	cfg.RDMA = &config.RDMAConfig{Enabled: true}
	if err := applyCloudBroker(context.Background(), Options{}, cfg, rootdomain.NewRuntimeRouter(nil)); !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
		t.Fatalf("rdma on broker-only node: %v", err)
	}
}
