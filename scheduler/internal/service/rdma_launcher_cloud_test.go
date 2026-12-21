// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
)

func TestRouterGangRankLauncher_RefusesCloudKind(t *testing.T) {
	t.Parallel()
	rt := cloudfake.NewRuntime("burst")
	for _, l := range []*RouterGangRankLauncher{
		{Router: rootdomain.NewRuntimeRouter(nil, rt)},
		{Router: rootdomain.NewRuntimeRouter(nil, rt), RuntimeKind: rt.Kind()},
	} {
		spec := rootdomain.WorkloadSpec{ID: "rank-0", Image: "img", Timeout: time.Minute}
		if l.RuntimeKind == "" {
			spec.Runtime = rt.Kind()
		}
		if _, err := l.StartRank(context.Background(), "node-a", spec); !errors.Is(err, rootdomain.ErrValidation) {
			t.Fatalf("StartRank on a cloud kind = %v, want ErrValidation", err)
		}
	}
	if n := len(rt.Submissions()); n != 0 {
		t.Fatalf("cloud runtime got %d submissions from a gang", n)
	}
}
