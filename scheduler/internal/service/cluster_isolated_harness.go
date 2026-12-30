// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// TrustedFixtureHarness is the restricted isolated harness (config
// isolated.trusted_fixture_harness, validated at load). When set, every isolated job must match
// a pinned fixture verbatim at head submit, member admission and member start, and only listed
// peers observe capabilities. Nil (the default): isolated work stays off because no capability
// probe or advertiser is wired by the composition root.
type TrustedFixtureHarness struct {
	AllowedSubmitters     []string
	AllowedDiscoveryPeers []string
	Fixtures              map[string]domain.TrustedFixture
}

// DiscoveryPeerAllowed reports whether peer is in the discovery allowlist.
func (h *TrustedFixtureHarness) DiscoveryPeerAllowed(peer string) bool {
	return peer != "" && slices.Contains(h.AllowedDiscoveryPeers, peer)
}

// SubmitterAllowed reports whether principal is in the submitter allowlist.
func (h *TrustedFixtureHarness) SubmitterAllowed(principal string) bool {
	return principal != "" && slices.Contains(h.AllowedSubmitters, principal)
}

// SetTrustedFixtureHarness wires the harness (composition root, before any isolated work).
// Nil or a harness without fixtures disables it.
func (s *Service) SetTrustedFixtureHarness(h *TrustedFixtureHarness) {
	if h == nil || len(h.Fixtures) == 0 {
		s.isoHarness = nil
		return
	}
	c := &TrustedFixtureHarness{
		AllowedSubmitters:     slices.Clone(h.AllowedSubmitters),
		AllowedDiscoveryPeers: slices.Clone(h.AllowedDiscoveryPeers),
		Fixtures:              maps.Clone(h.Fixtures),
	}
	s.isoHarness = c
}

// TrustedFixtureHarnessEnabled reports whether the harness is wired.
func (s *Service) TrustedFixtureHarnessEnabled() bool { return s.isoHarness != nil }

func launchSteps(steps []IsolatedOfflineStep) []domain.FixtureLaunchStep {
	out := make([]domain.FixtureLaunchStep, len(steps))
	for i, st := range steps {
		out[i] = domain.FixtureLaunchStep{Name: st.Name, Image: st.Image, Argv: st.Argv,
			Profile: st.Profile, InferenceEndpoint: st.InferenceEndpoint}
	}
	return out
}

// isolatedHeadJobCreator persists a head's isolated job (the sqlite store).
type isolatedHeadJobCreator interface {
	CreateIsolatedHeadJob(ctx context.Context, id string, raw []byte, iso domain.IsolationReq, in domain.IsolatedHeadIntent, submittedBy ...string) error
}

// ErrIsolatedSubmitRefused: a POST /v1/jobs carrying "isolation" was refused by the restricted
// head path (it never falls back to an ordinary job).
var ErrIsolatedSubmitRefused = errors.New("isolated submit refused")

// isolatedSourceKeys are raw-job keys requesting a source checkout; source-backed isolated jobs
// stay blocked until a verified fetch-commit capture exists.
var isolatedSourceKeys = []string{"build", "source", "source_commit", "sourceCommit", "repo", "git", "ref", "url"}

// SubmitIsolatedFixture is the restricted head submit path of a job carrying "isolation": the
// harness must be enabled, this machine a static isolated head, the authenticated caller an
// allowed submitter, the job not source-backed and its workload a verbatim match of a pinned
// fixture. The job is stored in isolated storage only, with the caller as its submitter; it is
// never queued as an ordinary job.
func (s *Service) SubmitIsolatedFixture(ctx context.Context, raw []byte) (string, error) {
	refuse := func(why string) (string, error) {
		return "", &domain.ValidationError{Problems: []string{ErrIsolatedSubmitRefused.Error() + ": " + why}}
	}
	h := s.isoHarness
	if h == nil {
		return refuse("isolated jobs are not enabled on this machine (no trusted fixture harness)")
	}
	if s.isoHead == nil {
		return refuse("this machine is not a static isolated head")
	}
	if err := s.isoHead.static(); err != nil {
		return refuse(err.Error())
	}
	by := submitterOf(ctx)
	if !h.SubmitterAllowed(by) {
		return refuse("the caller is not an allowed submitter")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return refuse("not a single JSON object")
	}
	for _, k := range isolatedSourceKeys {
		if _, ok := doc[k]; ok {
			return refuse("source-backed isolated jobs are blocked (raw_job." + k + ")")
		}
	}
	iso, err := domain.ParseIsolationReq(doc["isolation"])
	if err != nil {
		return refuse(err.Error())
	}
	if err := domain.ValidateIsolatedRawHeadJob(raw, iso); err != nil {
		return "", err
	}
	if _, err := domain.MatchTrustedFixtureRaw(raw, h.Fixtures); err != nil {
		return refuse(err.Error())
	}
	var id string
	if err := json.Unmarshal(doc["id"], &id); err != nil || !domain.ValidID(id) {
		return refuse("id: a valid job id is required")
	}
	st := s.isoHeadJobs
	if st == nil {
		return refuse("this store has no isolated head storage")
	}
	in := domain.IsolatedHeadIntent{HeadJob: id, HeadGeneration: 1, Version: 1}
	if err := st.CreateIsolatedHeadJob(ctx, id, raw, iso, in, by); err != nil {
		return "", err
	}
	wake(s.isoHeadWake)
	s.log.Info("isolated fixture job submitted", "job", id, "submitted_by", by)
	return id, nil
}

// IsolatedHostCheck is the live host check of the isolated runtime (QEMU/KVM only, the pinned
// gate present, the vsock namespace preflight); it reports the verified VMM.
type IsolatedHostCheck func(ctx context.Context) (vmm string, err error)

// HarnessCapabilityProbe builds the capability probe of an enabled harness: the host check must
// pass with VMM qemu, the requested isolation must be enabled by a fixture and, for
// KATA_INFERENCE, its endpoint must be within the bootstrap ceilings.
func HarnessCapabilityProbe(h *TrustedFixtureHarness, ceilings map[string]domain.InferenceCeiling, host IsolatedHostCheck) IsolatedCapabilityProbe {
	return func(ctx context.Context, req domain.IsolationReq) (bool, string) {
		if h == nil || host == nil {
			return false, "trusted fixture harness is not enabled"
		}
		if !domain.FixturesEnableProfile(h.Fixtures, req) {
			return false, "no trusted fixture enables this isolation"
		}
		if req.Profile == domain.IsolationProfileKataInference {
			if _, ok := ceilings[req.InferenceEndpoint]; !ok {
				return false, "inference endpoint is not within isolated.inference_endpoints"
			}
		}
		vmm, err := host(ctx)
		if err != nil {
			return false, err.Error()
		}
		if vmm != "qemu" {
			return false, "isolated runtime needs the qemu hypervisor"
		}
		if req.RequiredVMM != "" && req.RequiredVMM != vmm {
			return false, "required vmm not available"
		}
		return true, ""
	}
}

// HarnessCapabilityAdvertiser lists one capability per isolation the fixtures enable, only
// while the host check passes with VMM qemu (and, for KATA_INFERENCE, within the ceilings).
func HarnessCapabilityAdvertiser(h *TrustedFixtureHarness, ceilings map[string]domain.InferenceCeiling, host IsolatedHostCheck) IsolatedCapabilityAdvertiser {
	return func(ctx context.Context) []domain.IsolatedCapability {
		if h == nil || host == nil {
			return nil
		}
		if vmm, err := host(ctx); err != nil || vmm != "qemu" {
			return nil
		}
		var offline bool
		eps := map[string]bool{}
		for _, f := range h.Fixtures {
			iso, err := f.Isolation()
			if err != nil {
				continue
			}
			switch iso.Profile {
			case domain.IsolationProfileKataOffline:
				offline = true
			case domain.IsolationProfileKataInference:
				if _, ok := ceilings[iso.InferenceEndpoint]; ok {
					eps[iso.InferenceEndpoint] = true
				}
			}
		}
		var caps []domain.IsolatedCapability
		if offline {
			caps = append(caps, domain.IsolatedCapability{Profile: domain.IsolationProfileKataOffline,
				Token: domain.IsolationCapabilityToken(domain.IsolationProfileKataOffline), VMM: "qemu", VsockNetnsVerified: true})
		}
		if len(eps) > 0 {
			caps = append(caps, domain.IsolatedCapability{Profile: domain.IsolationProfileKataInference,
				Token: domain.IsolationCapabilityToken(domain.IsolationProfileKataInference), VMM: "qemu", VsockNetnsVerified: true,
				InferenceEndpoints: slices.Sorted(maps.Keys(eps))})
		}
		return caps
	}
}
