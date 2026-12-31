// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"errors"
	"reflect"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// TestOpenPolicyMatchesNilEngine keeps domain.OpenPolicy (the application layer's
// default when no policy provider is wired) in step with a nil *PolicyEngine.
func TestOpenPolicyMatchesNilEngine(t *testing.T) {
	open, nilEngine := domain.AppPolicy(domain.OpenPolicy{}), AsAppPolicy(nil)
	if open.Bound() || nilEngine.Bound() {
		t.Fatal("no policy must report Bound() false")
	}
	principals := []domain.Principal{
		{},
		{Subject: "agent-a", AuthMethod: "mtls"},
		{Subject: "u", AuthMethod: "oidc"},
		{AuthMethod: domain.AuthMethodDevicePeer, DevicePeerID: "node-1"},
		{Subject: "peer", AuthMethod: "peer_token"},
	}
	for _, p := range principals {
		for _, c := range []string{domain.CapVMLogs, domain.CapVMPrivileged, domain.CapDriveSnapshotAdmin, domain.CapHostShareAttach, domain.CapVMMetrics, domain.CapVMPreview} {
			a, _ := open.CheckCapability(p, c)
			b, _ := nilEngine.CheckCapability(p, c)
			if a != b {
				t.Errorf("CheckCapability(%+v, %q): open=%v nil engine=%v", p, c, a, b)
			}
		}
		la, oa := open.EffectiveLimits(p)
		lb, ob := nilEngine.EffectiveLimits(p)
		if !reflect.DeepEqual(la, lb) || oa != ob {
			t.Errorf("EffectiveLimits(%+v): open=%+v,%v nil engine=%+v,%v", p, la, oa, lb, ob)
		}
		if open.MayActFor(p, "x") != nilEngine.MayActFor(p, "x") {
			t.Errorf("MayActFor(%+v) differs", p)
		}
		if open.IsDriveOperator(p) != nilEngine.IsDriveOperator(p) {
			t.Errorf("IsDriveOperator(%+v) differs", p)
		}
		if open.DriveAccess(p).Operator() != nilEngine.DriveAccess(p).Operator() || open.DriveAccess(p).Allows("o", nil) != nilEngine.DriveAccess(p).Allows("o", nil) {
			t.Errorf("DriveAccess(%+v) differs", p)
		}
		if open.DriveSnapshotAdminAccess(p).Operator() != nilEngine.DriveSnapshotAdminAccess(p).Operator() {
			t.Errorf("DriveSnapshotAdminAccess(%+v).All differs", p)
		}
		if open.HostShareAccess(p).All() != nilEngine.HostShareAccess(p).All() {
			t.Errorf("HostShareAccess(%+v).All differs", p)
		}
		for name, f := range map[string]func(domain.AppPolicy) domain.VMAccess{
			"secret":  func(a domain.AppPolicy) domain.VMAccess { return a.VMSecretAccess(p) },
			"action":  func(a domain.AppPolicy) domain.VMAccess { return a.VMActionAccess(p) },
			"granted": func(a domain.AppPolicy) domain.VMAccess { return a.VMGrantedAccess(p) },
			"exec":    func(a domain.AppPolicy) domain.VMAccess { return a.VMExecAccess(p, "vm") },
			"launch":  func(a domain.AppPolicy) domain.VMAccess { return a.VMLaunchAccess(p, "img") },
			"log":     func(a domain.AppPolicy) domain.VMAccess { return a.VMLogAccess(p) },
		} {
			if f(open).All() != f(nilEngine).All() {
				t.Errorf("VM %s access (%+v).All differs", name, p)
			}
		}
		if (open.CheckNewVM(p, "o", nil) == nil) != (nilEngine.CheckNewVM(p, "o", nil) == nil) {
			t.Errorf("CheckNewVM(%+v) differs", p)
		}
		if (open.CheckNewDrive(p, "o", nil) == nil) != (nilEngine.CheckNewDrive(p, "o", nil) == nil) {
			t.Errorf("CheckNewDrive(%+v) differs", p)
		}
		if !errors.Is(open.CheckTagChange(p, nil, []string{"t"}), nilEngine.CheckTagChange(p, nil, []string{"t"})) {
			if (open.CheckTagChange(p, nil, []string{"t"}) == nil) != (nilEngine.CheckTagChange(p, nil, []string{"t"}) == nil) {
				t.Errorf("CheckTagChange(%+v) differs", p)
			}
		}
	}
}
