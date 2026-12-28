// SPDX-License-Identifier: Apache-2.0

// Package isolatedkata adapts the host Kata offline backend
// (internal/infra/isolatedkata) to the scheduler's isolated executor ports.
package isolatedkata

import (
	"context"

	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Launcher implements service.IsolatedLauncher.
type Launcher struct{ L *ik.Launcher }

// Launch maps the step and launches it; every shared host surface is passed on so the
// backend refuses it independently.
func (a Launcher) Launch(ctx context.Context, memberJobID, gen string, st service.IsolatedOfflineStep, token string) (service.IsolatedSandbox, error) {
	sb, err := a.L.Launch(ctx, memberJobID, gen, Step(st), token)
	if sb == nil {
		return nil, err
	}
	return sb, err
}

// Step converts a scheduler step to a backend step.
func Step(st service.IsolatedOfflineStep) ik.Step {
	var surf []string
	add := func(on bool, name string) {
		if on {
			surf = append(surf, name)
		}
	}
	add(len(st.HostShares) > 0, "host_shares")
	add(len(st.Volumes) > 0, "volumes")
	add(len(st.Caches) > 0, "caches")
	add(len(st.DeviceClasses) > 0, "device_classes")
	add(len(st.RemoteDevices) > 0, "remote_devices")
	add(st.ReuseWorkspace, "workspace reuse")
	add(st.Network != "" && st.Network != "none", "network "+st.Network)
	return ik.Step{Name: st.Name, Image: st.Image, Argv: st.Argv, Attempt: st.Attempt, Profile: st.Profile, Final: st.Final, Surfaces: surf,
		InferenceEndpoint: st.InferenceEndpoint}
}

var (
	_ service.IsolatedLauncher   = Launcher{}
	_ service.IsolatedSandbox    = (*ik.Sandbox)(nil)
	_ service.IsolatedSandboxOps = ik.Ops{}
	_ service.IsolatedOutputSink = ik.Ops{}
)
