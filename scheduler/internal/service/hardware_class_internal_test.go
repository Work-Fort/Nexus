// SPDX-License-Identifier: Apache-2.0
package service

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestHardwareClassOfFollowsLinks(t *testing.T) {
	real := evalSymlinks
	t.Cleanup(func() { evalSymlinks = real })
	links := map[string]string{
		"/dev/char/226:128": "/dev/dri/renderD128",
		"/dev/my-gpu":       "/dev/nvidia0",
		"/dev/dri/fake":     "/dev/ttyS0",
	}
	evalSymlinks = func(p string) (string, error) {
		if t, ok := links[p]; ok {
			return t, nil
		}
		return "", os.ErrNotExist
	}
	for in, want := range map[string]rootdomain.DeviceClass{
		"/dev/char/226:128":                rootdomain.DeviceClassGPU,
		"/dev/char/226:128:/dev/dri/card0": rootdomain.DeviceClassGPU,
		"/dev/my-gpu:/dev/nvidia0:rwm":     rootdomain.DeviceClassGPU,
		"/dev/dri/fake":                    rootdomain.DeviceClassHost,
		"/dev/kfdx":                        rootdomain.DeviceClassHost,
		"/dev/drivers":                     rootdomain.DeviceClassHost,
		"/dev/accelerometer":               rootdomain.DeviceClassHost,
		"/dev/infiniband/uverbs0":          rootdomain.DeviceClassRDMA,
		"vendor.example/gpu=0":             rootdomain.DeviceClassGPU,
	} {
		if got := hardwareClassOf(in); got != want {
			t.Errorf("hardwareClassOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// A placement document that can't be read can't be checked, so it is refused
// rather than read as needing no hardware.
func TestJobDeviceClassesRefusesUnreadableDoc(t *testing.T) {
	s := &Service{}
	for _, doc := range []string{`{"device_classes": "gpu"}`, `{"device_classes": [`, `[]`} {
		_, err := s.jobDeviceClasses(&domain.JobSpec{Place: &domain.PlaceSpec{Doc: json.RawMessage(doc)}})
		var v *domain.ValidationError
		if !errors.As(err, &v) {
			t.Errorf("doc %s: %v, want a validation error", doc, err)
		}
	}
	got, err := s.jobDeviceClasses(&domain.JobSpec{Place: &domain.PlaceSpec{Doc: json.RawMessage(`{"device_classes": ["gpu"]}`)}})
	if err != nil || !rootdomain.HasDeviceClass(got, rootdomain.DeviceClassGPU) {
		t.Errorf("readable doc: %v, %v", got, err)
	}
}
