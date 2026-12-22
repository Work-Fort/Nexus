// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestWorkloadAdapter_RefusesCloudAndCloudOnlyFields(t *testing.T) {
	t.Parallel()
	cases := map[string]domain.WorkloadSpec{
		"cloud kind": {ID: "w", Runtime: domain.CloudRuntimeKind("burst"), Image: "img", Timeout: time.Minute},
		"podman":     {ID: "w", Runtime: domain.RuntimePodman, Image: "img"},
		"unknown":    {ID: "w", Runtime: "docker", Image: "img"},
		"secrets":    {ID: "w", Image: "img", SecretRefs: map[string]string{"TOKEN": "ref"}},
		"init":       {ID: "w", Image: "img", Init: &domain.WorkloadInit{Image: "img", SharedPath: "/nexus"}},
	}
	for name, spec := range cases {
		b := newFakeBackend()
		adapter := newWorkloadAdapterWithBackend(b)
		if _, err := adapter.Run(context.Background(), spec); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: Run = %v, want ErrValidation", name, err)
		}
		if len(b.containers) != 0 {
			t.Errorf("%s: a container was created", name)
		}
	}
}
