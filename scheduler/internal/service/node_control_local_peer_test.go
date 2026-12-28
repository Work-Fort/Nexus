// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestLocalEvictionPeerNilSafe(t *testing.T) {
	var s *Service
	if got := s.LocalEvictionPeer(); got.Cordoned || len(got.Taints) != 0 {
		t.Fatalf("nil service peer = %+v, want zero", got)
	}
	if got := (&Service{}).LocalEvictionPeer(); got.Cordoned || len(got.Taints) != 0 {
		t.Fatalf("no node control peer = %+v, want zero", got)
	}
}

// A node without local workloads refuses every VM, even after its taint list
// was replaced without the system taint.
func TestLocalEvictionPeerKeepsNoLocalWorkloads(t *testing.T) {
	svc := newTestServicePhase62(t, func(d *Deps) {
		d.InitialTaints = domain.WithNoLocalWorkloadsTaint(nil, true)
	})
	svc.cfg.NoLocalWorkloads = true
	if err := svc.SetNodeTaints(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	err := rootdomain.CheckNodeAdmitsVM(svc.LocalEvictionPeer(), []string{"tolerate-any"})
	if !errors.Is(err, rootdomain.ErrNodeUnschedulable) {
		t.Fatalf("want ErrNodeUnschedulable, got %v", err)
	}
}

// The cloud-broker taint stays on the node but never blocks an ordinary VM.
func TestLocalEvictionPeerCloudBrokerAdmitsVM(t *testing.T) {
	svc := newTestServicePhase62(t, func(d *Deps) {
		d.InitialTaints = domain.WithCloudBrokerTaint(nil, true)
	})
	peer := svc.LocalEvictionPeer()
	if len(peer.Taints) != 1 || peer.Taints[0].Key != rootdomain.NodeTaintCloudBroker {
		t.Fatalf("taints = %+v, want the cloud-broker taint", peer.Taints)
	}
	if err := rootdomain.CheckNodeAdmitsVM(peer, nil); err != nil {
		t.Fatalf("cloud broker refused an ordinary VM: %v", err)
	}
}
