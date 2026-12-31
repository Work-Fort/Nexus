// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// CreateVM looks at the host only for subpaths; a hung one must fail it.
func TestCreateVMHungHostShareSubpathFailsFast(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	svc := NewVMService(nil, nil, nil,
		WithHostPathTimeout(10*time.Millisecond),
		WithConfig(VMServiceConfig{HostShares: []domain.HostShare{
			{Name: "nfs", HostPath: "/srv/nfs", ContainerPath: "/nfs", AllowSubpaths: true},
		}}))
	svc.checkSubpath = func(_, _ domain.HostShare) error {
		<-release
		return nil
	}
	_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "hung", Shares: []string{"nfs/team-a"}})
	if !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("CreateVM: err = %v, want ErrUnavailable", err)
	}
}

func TestProbeHostShareStopsWhenContextEnds(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	svc := NewVMService(nil, nil, nil, WithHostPathTimeout(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := svc.probeHostShare(ctx, "stat", domain.HostShare{Name: "nfs"}, func() error {
		<-release
		return nil
	})
	if !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}
