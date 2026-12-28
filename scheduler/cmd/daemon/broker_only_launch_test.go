// SPDX-License-Identifier: Apache-2.0

package daemon

import "testing"

// A broker-only node (local_workloads: false, vm-enabled: false) with any step_launch
// but container starts without connecting to containerd; container or an explicit
// container_socket still connects.
func TestBrokerOnlyNodeDoesNotConnectContainerd(t *testing.T) {
	cfg := brokerOnlyConfig(false)
	for _, launch := range []string{"detached", "systemd", "child"} {
		cfg.Runner.StepLaunch = launch
		if connectsContainerd(cfg, launch) {
			t.Errorf("broker-only node with step_launch %s connects containerd", launch)
		}
	}
	if !connectsContainerd(cfg, "container") {
		t.Error("step_launch container must connect containerd")
	}
	cfg.Runner.ContainerSocket = "/run/containerd/containerd.sock"
	if !connectsContainerd(cfg, "detached") {
		t.Error("an explicit container_socket must connect containerd")
	}
}
