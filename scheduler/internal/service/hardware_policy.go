// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// mayUseHardware refuses a job that needs a hardware class the submitter's policy does not
// grant to jobs (job_device_classes). A job submitted for another principal needs the grant
// of both. spec is the job after its build profile is expanded.
func (s *Service) mayUseHardware(ctx context.Context, spec *domain.JobSpec) error {
	if s.authPolicy == nil {
		return nil
	}
	caller, ok := rootdomain.PrincipalFromContext(ctx)
	if !ok || (caller.AuthMethod == "loopback" && caller.Subject == "loopback") {
		return nil
	}
	want, err := s.jobDeviceClasses(spec)
	if err != nil {
		return err
	}
	if len(want) == 0 {
		return nil
	}
	principals := []rootdomain.Principal{caller}
	// The caller naming itself, by subject or by its "oidc:<subject>" identity, is
	// checked once as itself (with its groups), not again as a bare name.
	if name := strings.TrimSpace(spec.Principal); name != "" && name != strings.TrimSpace(caller.Subject) && name != caller.Identity() {
		principals = append(principals, rootdomain.Principal{Subject: name})
	}
	policy := s.authPolicy()
	for _, p := range principals {
		granted, limited := policy.JobDeviceClasses(p)
		if !limited {
			continue
		}
		if cls := rootdomain.MissingDeviceClass(granted, want); cls != "" {
			return forbidden("%q may not submit a job that uses %s hardware (job_device_classes does not grant it)", p.Subject, cls)
		}
	}
	return nil
}

// jobDeviceClasses are the hardware classes a job needs: its device classes (a build
// profile's are merged into them) and those of its engine's devices. A job to place has
// them in its placement block and document, read against this machine's configuration.
func (s *Service) jobDeviceClasses(spec *domain.JobSpec) ([]rootdomain.DeviceClass, error) {
	want := append([]rootdomain.DeviceClass(nil), spec.DeviceClasses...)
	engine := spec.Server.Engine
	cfg := s.policy()
	if pl := spec.Place; pl != nil {
		want = append(want, pl.DeviceClasses...)
		var doc struct {
			Build struct {
				Profile string `json:"profile"`
			} `json:"build"`
			Server struct {
				Engine string `json:"engine"`
			} `json:"server"`
			DeviceClasses []rootdomain.DeviceClass `json:"device_classes"`
		}
		// A document that can't be read here can't be checked, so it is refused.
		if len(pl.Doc) > 0 {
			if err := json.Unmarshal(pl.Doc, &doc); err != nil {
				return nil, &domain.ValidationError{Problems: []string{"place: its job document can't be read to check its hardware: " + err.Error()}}
			}
		}
		want = append(want, doc.DeviceClasses...)
		if cfg != nil && cfg.Builds != nil {
			if prof := cfg.Builds.Profiles[doc.Build.Profile]; prof != nil {
				want = append(want, prof.Devices...)
			}
		}
		engine = doc.Server.Engine
	}
	if set := cfg.Engine(engine); set != nil {
		for _, d := range set.Devices {
			want = append(want, hardwareClassOf(d))
		}
		for i, a := range set.ExtraRunArgs {
			if v, ok := strings.CutPrefix(a, "--device="); ok {
				want = append(want, hardwareClassOf(v))
			} else if a == "--device" && i+1 < len(set.ExtraRunArgs) {
				want = append(want, hardwareClassOf(set.ExtraRunArgs[i+1]))
			}
		}
	}
	return want, nil
}

// evalSymlinks is replaced in tests.
var evalSymlinks = filepath.EvalSymlinks

// hardwareClassOf classifies a --device argument: a CDI name, or a host path with an
// optional ":container:permissions". A host path is classified by the node it links to,
// as the VM service does.
func hardwareClassOf(device string) rootdomain.DeviceClass {
	device = strings.TrimSpace(device)
	if _, _, _, ok := rootdomain.ParseCDIDevice(device); ok {
		return rootdomain.ClassifyHardware(device, nil)
	}
	return rootdomain.ClassifyHardware(rootdomain.DeviceArgHostPath(device), evalSymlinks)
}
