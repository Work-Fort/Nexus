// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// SetAdvertisedAddress sets the host:port other machines reach this node at,
// such as the target a Prometheus server scrapes. The operator configures it
// (advertise_address with the listener's port); Nexus never guesses it. Empty
// unsets it.
func (s *VMService) SetAdvertisedAddress(hostPort string) {
	hostPort = strings.TrimSpace(hostPort)
	s.advertised.Store(&hostPort)
}

// AdvertisedAddress returns the address SetAdvertisedAddress set, or "".
func (s *VMService) AdvertisedAddress() string {
	if p := s.advertised.Load(); p != nil {
		return *p
	}
	return ""
}

// MetricsAccess returns the VMs whose metrics endpoints the caller may
// discover and scrape: those its vm:metrics rules cover (node:admin covers
// every VM).
func (s *VMService) MetricsAccess(ctx context.Context) domain.VMAccess {
	return s.actionAccess(ctx, domain.CapVMMetrics)
}

// CheckMetrics reports whether the caller may scrape vm's metrics endpoints.
func (s *VMService) CheckMetrics(ctx context.Context, vm *domain.VM) error {
	if !s.MetricsAccess(ctx).Allows(vm.Owner, vm.Tags) {
		return errOutOfScope([]string{domain.CapVMMetrics})
	}
	return nil
}

// PreviewAccess returns the VMs whose preview endpoints the caller may reach:
// those a rule granting vm:preview covers (node:admin covers every VM). Unlike
// MetricsAccess it needs the grant itself, not only that the request was
// admitted: a preview reaches whatever the VM serves, with any method. A person
// authenticated by OIDC gets none, whatever the policy grants: previews are for
// services, which serve them to browsers from an origin of their own.
func (s *VMService) PreviewAccess(ctx context.Context) domain.VMAccess {
	p, pe := s.CallerPolicy(ctx)
	if p.IsOIDC() {
		return domain.NoVMAccess()
	}
	return pe.VMGrantedAccess(p, domain.CapVMPreview)
}

// CheckPreview reports whether the caller may reach vm's preview endpoints.
func (s *VMService) CheckPreview(ctx context.Context, vm *domain.VM) error {
	if p, _ := s.CallerPolicy(ctx); p.IsOIDC() {
		return domain.ErrPreviewServicesOnly
	}
	if !s.PreviewAccess(ctx).Allows(vm.Owner, vm.Tags) {
		return errOutOfScope([]string{domain.CapVMPreview})
	}
	return nil
}

// ErrVMStopped is the cause of a context that UntilStopped cancelled because
// the VM stopped.
var ErrVMStopped = errors.New("the vm stopped")

// UntilStopped returns a context that is cancelled when VM id (not a name)
// stops or is deleted. Read the VM's state after calling it, or a stop just
// before goes unseen. The caller must call cancel.
func (s *VMService) UntilStopped(ctx context.Context, id string) (_ context.Context, cancel func()) {
	ctx, cancelCause := context.WithCancelCause(ctx)
	w := &stopWatch{cancel: cancelCause}
	s.stopWatchMu.Lock()
	if s.stopWatches == nil {
		s.stopWatches = make(map[string]map[*stopWatch]struct{})
	}
	if s.stopWatches[id] == nil {
		s.stopWatches[id] = make(map[*stopWatch]struct{})
	}
	s.stopWatches[id][w] = struct{}{}
	s.stopWatchMu.Unlock()
	return ctx, func() {
		s.stopWatchMu.Lock()
		delete(s.stopWatches[id], w)
		if len(s.stopWatches[id]) == 0 {
			delete(s.stopWatches, id)
		}
		s.stopWatchMu.Unlock()
		cancelCause(nil)
	}
}

type stopWatch struct{ cancel context.CancelCauseFunc }

// endStopWatches cancels the UntilStopped contexts of VM id.
func (s *VMService) endStopWatches(id string) {
	s.stopWatchMu.Lock()
	defer s.stopWatchMu.Unlock()
	for w := range s.stopWatches[id] {
		w.cancel(ErrVMStopped)
	}
}
