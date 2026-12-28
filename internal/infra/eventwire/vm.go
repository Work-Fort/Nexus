// SPDX-License-Identifier: Apache-2.0

// Package eventwire translates domain events to their workfort.nexus.v1 Proto
// messages.
package eventwire

import (
	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// VMEndpoints returns eps as workfort.nexus.v1.VmEndpoint messages, nil for
// none. Address is the published "<advertised address>:<host port>", empty
// while the endpoint is not published (a "metrics"-only endpoint is reached
// through Nexus).
func VMEndpoints(eps []domain.VMEndpoint) []*nexusv1.VmEndpoint {
	if len(eps) == 0 {
		return nil
	}
	out := make([]*nexusv1.VmEndpoint, 0, len(eps))
	for _, e := range eps {
		out = append(out, &nexusv1.VmEndpoint{
			Name:     e.Name,
			Port:     uint32(e.Port), //nolint:gosec // validated 1..65535
			Protocol: e.Protocol,
			Roles:    append([]string(nil), e.Roles...),
			Path:     e.Path,
			Address:  e.Address,
		})
	}
	return out
}

// VMEvent is the typed VmEvent of a webhook event. A hold event carries the
// typed hold and, for releases, the outcome (release_outcome); metadata keeps a
// copy for older readers.
func VMEvent(ev domain.VMWebhookEvent) *nexusv1.VmEvent {
	msg := &nexusv1.VmEvent{
		Meta:      &commonv1.EventMeta{Source: "nexus", Subject: ev.VMID},
		Type:      ev.Type,
		VmId:      ev.VMID,
		VmName:    ev.VMName,
		NodeId:    ev.NodeID,
		Owner:     ev.Owner,
		RunsAs:    ev.RunsAs,
		State:     ev.State,
		Reason:    ev.Reason,
		Timestamp: timestamppb.New(ev.At),
		Tags:      ev.Tags,
		Labels:    ev.Labels,
		ProjectId: ev.ProjectID,
		Endpoints: VMEndpoints(ev.Endpoints),
	}
	if ev.ExitCode != nil {
		c := int32(*ev.ExitCode) //nolint:gosec // a process exit code
		msg.ExitCode = &c
	}
	if ev.DrainDeadline != nil {
		msg.DrainDeadline = timestamppb.New(*ev.DrainDeadline)
	}
	h := ev.Hold
	if h == nil {
		return msg
	}
	meta := map[string]any{
		"hold_generation": float64(h.Generation),
		"hold_id":         h.HoldID,
		"principal":       h.Principal,
		"held":            h.Held,
		"paused":          h.Paused,
	}
	if h.Outcome != "" {
		meta["outcome"] = h.Outcome
	}
	md, err := structpb.NewStruct(meta)
	if err != nil {
		log.Warn("vm event metadata", "type", "vm."+ev.Type, "err", err)
	}
	msg.Metadata = md
	msg.Hold = &nexusv1.VmHold{
		Held:       h.Held,
		Generation: domain.HoldGeneration32(h.Generation),
		HoldId:     h.HoldID,
		Reason:     h.Reason,
		Principal:  h.Principal,
	}
	msg.ReleaseOutcome = h.Outcome
	return msg
}
