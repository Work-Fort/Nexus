// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// On a cloud broker, replacing the taint list never drops the cloud-broker taint.
func TestSetNodeTaintsKeepsCloudBrokerTaint(t *testing.T) {
	ctx := context.Background()
	svc := newTestServicePhase62(t, func(d *Deps) {
		d.InitialTaints = domain.WithCloudBrokerTaint(nil, true)
	})
	for _, list := range [][]domain.Taint{nil, {{Key: "maint", Effect: domain.EffectNoSchedule}}} {
		if err := svc.SetNodeTaints(ctx, list); err != nil {
			t.Fatalf("SetNodeTaints(%v): %v", list, err)
		}
		got := nodeTaints(svc)
		if !domain.HasCloudBrokerTaint(got) || len(got) != len(list)+1 {
			t.Fatalf("taints after SetNodeTaints(%v) = %v, want them plus the cloud-broker taint", list, got)
		}
	}

	plain := newTestServicePhase62(t, nil)
	if err := plain.SetNodeTaints(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := nodeTaints(plain); len(got) != 0 {
		t.Fatalf("non-broker taints = %v, want none", got)
	}
}

func nodeTaints(s *Service) []domain.Taint {
	s.nodeCtrl.mu.RLock()
	defer s.nodeCtrl.mu.RUnlock()
	return s.nodeCtrl.scheduleStateLocked().Taints
}
