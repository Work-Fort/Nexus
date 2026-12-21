// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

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
	hostEngine := &config.Config{Engines: map[string]*config.EngineConfig{"e": {ImageName: "img", Network: "host"}}}
	ok := Options{CloudBroker: true, MetadataBlock: func(context.Context) error { return nil }}
	if err := applyCloudBroker(ctx, ok, hostEngine, rootdomain.NewRuntimeRouter(nil)); !errors.Is(err, rootdomain.ErrHostNetworkOnCloudNode) {
		t.Fatalf("host engine: %v", err)
	}
}
