// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"path"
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
	want := s.jobDeviceClasses(spec)
	if len(want) == 0 {
		return nil
	}
	principals := []rootdomain.Principal{caller}
	if name := strings.TrimSpace(spec.Principal); name != "" && name != strings.TrimSpace(caller.Subject) {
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
func (s *Service) jobDeviceClasses(spec *domain.JobSpec) []rootdomain.DeviceClass {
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
		// a field of another shape is the member's to refuse; the others are still read
		_ = json.Unmarshal(pl.Doc, &doc)
		want = append(want, doc.DeviceClasses...)
		if cfg.Builds != nil {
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
	return want
}

// hardwareClassOf classifies a --device argument: a CDI name, or a host path with an
// optional ":container:permissions".
func hardwareClassOf(device string) rootdomain.DeviceClass {
	device = strings.TrimSpace(device)
	if _, class, _, ok := rootdomain.ParseCDIDevice(device); ok {
		switch class {
		case "gpu":
			return rootdomain.DeviceClassGPU
		case "npu", "accel":
			return rootdomain.DeviceClassNPU
		case "rdma", "infiniband":
			return rootdomain.DeviceClassRDMA
		}
		return rootdomain.DeviceClassHost
	}
	host, _, _ := strings.Cut(device, ":")
	host = path.Clean(host)
	switch {
	case host == "/dev/kfd", host == "/dev/dri", strings.HasPrefix(host, "/dev/dri/"), strings.HasPrefix(host, "/dev/nvidia"):
		return rootdomain.DeviceClassGPU
	case strings.HasPrefix(host, "/dev/accel"):
		return rootdomain.DeviceClassNPU
	case host == "/dev/infiniband", strings.HasPrefix(host, "/dev/infiniband/"):
		return rootdomain.DeviceClassRDMA
	}
	return rootdomain.DeviceClassHost
}
