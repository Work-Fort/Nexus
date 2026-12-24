// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/brokernet"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

func init() {
	brokerBypassListers = func() (rootdomain.BypassNetworkLister, *brokernet.PodmanLister) { return nil, nil }
}

func TestApplyCloudBrokerOff(t *testing.T) {
	router := rootdomain.NewRuntimeRouter(nil)
	if err := applyCloudBroker(context.Background(), Options{}, &config.Config{}, router); err != nil {
		t.Fatal(err)
	}
	if router.CloudBroker() {
		t.Fatal("router marked as cloud broker")
	}
}

func TestApplyCloudBrokerInstallsBlockFirst(t *testing.T) {
	router := rootdomain.NewRuntimeRouter(nil)
	calls := 0
	opts := Options{CloudBroker: true, MetadataBlock: func(context.Context) error { calls++; return nil }}
	if err := applyCloudBroker(context.Background(), opts, &config.Config{}, router); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || !router.CloudBroker() {
		t.Fatalf("calls=%d broker=%v", calls, router.CloudBroker())
	}
}

func TestApplyCloudBrokerRefuses(t *testing.T) {
	ctx := context.Background()
	if err := applyCloudBroker(ctx, Options{CloudBroker: true}, &config.Config{}, rootdomain.NewRuntimeRouter(nil)); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("no block: %v", err)
	}
	boom := errors.New("boom")
	failing := Options{CloudBroker: true, MetadataBlock: func(context.Context) error { return boom }}
	if err := applyCloudBroker(ctx, failing, &config.Config{}, rootdomain.NewRuntimeRouter(nil)); !errors.Is(err, boom) {
		t.Fatalf("failing block: %v", err)
	}
	ok := Options{CloudBroker: true, MetadataBlock: func(context.Context) error { return nil }}
	rdma := &config.Config{RDMA: &config.RDMAConfig{Enabled: true}}
	if err := applyCloudBroker(ctx, ok, rdma, rootdomain.NewRuntimeRouter(nil)); !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
		t.Fatalf("rdma on broker: %v", err)
	}
	// shared host-network engine definitions start: they never run on the broker
	hostEngine := &config.Config{Engines: map[string]*config.EngineConfig{"e": {ImageName: "img", Network: "host"}}}
	router := rootdomain.NewRuntimeRouter(nil)
	if err := applyCloudBroker(ctx, ok, hostEngine, router); err != nil || !router.CloudBroker() {
		t.Fatalf("host engine definition: %v (broker %v)", err, router.CloudBroker())
	}
}

func TestApplyCloudBrokerEnabledByAccount(t *testing.T) {
	ctx := context.Background()
	cfg := &config.Config{}
	cfg.Cloud.Accounts = map[string]*config.CloudAccountConfig{"main": {Provider: "aws", Region: "r", CredentialsFile: "/x"}}
	router := rootdomain.NewRuntimeRouter(nil)
	if err := applyCloudBroker(ctx, Options{}, cfg, router); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("account without metadata block must refuse start: %v", err)
	}
	calls := 0
	opts := Options{MetadataBlock: func(context.Context) error { calls++; return nil }}
	if err := applyCloudBroker(ctx, opts, cfg, router); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || !router.CloudBroker() {
		t.Fatalf("calls=%d broker=%v", calls, router.CloudBroker())
	}
	img := "docker.io/library/busybox@sha256:" + strings.Repeat("a", 64)
	_, err := router.Run(ctx, rootdomain.WorkloadSpec{ID: "w", Image: img, Runtime: rootdomain.RuntimePodman, Network: rootdomain.NetworkSpec{Mode: rootdomain.NetworkHost}})
	if !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
		t.Fatalf("host workload on account node: %v", err)
	}
}

type fakeLister []rootdomain.BypassNetwork

func (f fakeLister) BypassNetworks(context.Context) ([]rootdomain.BypassNetwork, error) {
	return f, nil
}

func TestApplyCloudBrokerRefusesBypassNetworks(t *testing.T) {
	old := brokerBypassListers
	t.Cleanup(func() { brokerBypassListers = old })
	brokerBypassListers = func() (rootdomain.BypassNetworkLister, *brokernet.PodmanLister) {
		return fakeLister{{Name: "mv0", Driver: "macvlan", Source: "netlink"}}, nil
	}
	opts := Options{CloudBroker: true, MetadataBlock: func(context.Context) error { return nil }}
	err := applyCloudBroker(context.Background(), opts, &config.Config{}, rootdomain.NewRuntimeRouter(nil))
	if !errors.Is(err, rootdomain.ErrBypassNetworkOnCloudNode) {
		t.Fatalf("macvlan link on broker: %v", err)
	}
}

func TestWatchMetadataBlockReapplies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 4)
	done := make(chan struct{})
	go func() {
		watchMetadataBlock(ctx, func(context.Context) (bool, error) {
			select {
			case calls <- struct{}{}:
			default:
			}
			return true, nil
		}, time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	select {
	case <-calls:
	case <-time.After(5 * time.Second):
		t.Fatal("ensure never called")
	}
	cancel()
	<-done
}
