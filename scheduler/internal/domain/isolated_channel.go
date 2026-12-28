// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// The single-endpoint host AF_VSOCK inference channel of ISOLATION_PROFILE_KATA_INFERENCE.
// Bootstrap config declares ceilings only (InferenceCeiling); every use is authorized by a
// durable per-generation DB grant (ChannelGrant) within those ceilings. KATA_OFFLINE never gets
// a channel (ChannelModeNone, zero guest data listeners).
const (
	// VsockHostCID is the well-known host CID the guest dials.
	VsockHostCID uint32 = 2
	// KataControlPort is reserved for the Kata agent control channel; never an inference port.
	KataControlPort uint32 = 1024
	// MinInferencePort is the lowest port the launcher may select for the inference channel.
	MinInferencePort uint32 = 1025

	// EnvVsockHostCID and EnvVsockInferencePort are the generic variables Nexus injects; the
	// trusted job launcher formats its own client URL from them.
	EnvVsockHostCID       = "NEXUS_VSOCK_HOST_CID"
	EnvVsockInferencePort = "NEXUS_VSOCK_INFERENCE_PORT"

	// InferenceHost is the only Host header the channel accepts.
	InferenceHost = "vsock.local"

	ChannelModeNone           = "NONE"
	ChannelModeSingleEndpoint = "SINGLE_ENDPOINT"

	ChannelGrantActive  = "active"
	ChannelGrantRevoked = "revoked"
)

// InferenceRoutes are the only exact POST routes a ceiling may allow.
var InferenceRoutes = []string{"/v1/chat/completions", "/v1/responses"}

// InferenceHeaderAllowlist is the explicit set of caller headers copied upstream. Everything
// else is dropped (an allowlist, never a denylist).
var InferenceHeaderAllowlist = []string{"Content-Type", "Accept"}

// Errors.
var (
	ErrChannelRefused         = errors.New("inference channel refused")
	ErrChannelGrantRevoked    = errors.New("inference channel grant revoked")
	ErrChannelGrantNotFound   = errors.New("inference channel grant not found")
	ErrChannelNotReleased     = errors.New("inference channel: workload not released for this generation")
	ErrChannelBudgetExhausted = errors.New("inference channel budget exhausted")
)

// InferenceCeiling is one bootstrap allowlist entry (isolated.inference_endpoints.<name>). The
// API can never loosen it; grants must fit inside it.
type InferenceCeiling struct {
	Name            string        `koanf:"name" json:"name"`
	Origin          string        `koanf:"origin" json:"origin"`             // https://host[:port], no path
	CAFile          string        `koanf:"ca_file" json:"ca_file"`           // pinned upstream CA bundle
	AuthEnv         string        `koanf:"auth_env" json:"auth_env"`         // host-side env var holding the upstream credential
	Routes          []string      `koanf:"routes" json:"routes"`             // exact POST routes
	Models          []string      `koanf:"models" json:"models"`             // model ceiling
	MaxTokens       int           `koanf:"max_tokens" json:"max_tokens"`     // per request
	MaxRequests     int           `koanf:"max_requests" json:"max_requests"` // per grant
	MaxTokenBudget  int           `koanf:"max_token_budget" json:"max_token_budget"`
	MaxConcurrency  int           `koanf:"max_concurrency" json:"max_concurrency"`
	MaxRequestBytes int64         `koanf:"max_request_bytes" json:"max_request_bytes"`
	IdleTimeout     time.Duration `koanf:"idle_timeout" json:"idle_timeout"`
	TotalTimeout    time.Duration `koanf:"total_timeout" json:"total_timeout"`
}

// Validate checks a ceiling is complete and pins an exact https origin.
func (c InferenceCeiling) Validate() error {
	bad := func(f string, a ...any) error {
		return fmt.Errorf("%w: endpoint %q: %s", ErrChannelRefused, c.Name, fmt.Sprintf(f, a...))
	}
	if c.Name == "" {
		return bad("empty name")
	}
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return bad("origin must be an exact https://host[:port] origin")
	}
	if c.CAFile == "" || c.AuthEnv == "" {
		return bad("ca_file and auth_env are required")
	}
	if len(c.Routes) == 0 {
		return bad("no routes")
	}
	for _, r := range c.Routes {
		if !slices.Contains(InferenceRoutes, r) {
			return bad("route %q is not an allowed exact POST route", r)
		}
	}
	if len(c.Models) == 0 {
		return bad("no models")
	}
	if c.MaxTokens <= 0 || c.MaxRequests <= 0 || c.MaxTokenBudget <= 0 || c.MaxConcurrency <= 0 ||
		c.MaxRequestBytes <= 0 || c.IdleTimeout <= 0 || c.TotalTimeout <= 0 {
		return bad("every limit must be positive")
	}
	return nil
}

// ChannelGrant is the durable grant for one claimed (sandbox_generation, member_job_id, attempt).
type ChannelGrant struct {
	SandboxGeneration string
	MemberJobID       string
	Attempt           int
	Endpoint          string
	Route             string
	Models            []string
	MaxTokens         int
	RequestBudget     int
	TokenBudget       int
	MaxConcurrency    int
	State             string
	RequestsUsed      int
	TokensUsed        int
	Reason            string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// WithinCeiling checks the grant authorizes nothing the ceiling does not.
func (g ChannelGrant) WithinCeiling(c InferenceCeiling) error {
	bad := func(f string, a ...any) error {
		return fmt.Errorf("%w: grant for %s: %s", ErrChannelRefused, g.MemberJobID, fmt.Sprintf(f, a...))
	}
	switch {
	case g.SandboxGeneration == "" || g.MemberJobID == "" || g.Attempt <= 0:
		return bad("needs sandbox_generation, member_job_id and attempt")
	case g.Endpoint != c.Name:
		return bad("endpoint %q is not %q", g.Endpoint, c.Name)
	case !slices.Contains(c.Routes, g.Route):
		return bad("route %q outside the ceiling", g.Route)
	case len(g.Models) == 0:
		return bad("no models")
	case g.MaxTokens <= 0 || g.MaxTokens > c.MaxTokens:
		return bad("max_tokens %d outside (0, %d]", g.MaxTokens, c.MaxTokens)
	case g.RequestBudget <= 0 || g.RequestBudget > c.MaxRequests:
		return bad("request_budget %d outside (0, %d]", g.RequestBudget, c.MaxRequests)
	case g.TokenBudget <= 0 || g.TokenBudget > c.MaxTokenBudget:
		return bad("token_budget %d outside (0, %d]", g.TokenBudget, c.MaxTokenBudget)
	case g.MaxConcurrency <= 0 || g.MaxConcurrency > c.MaxConcurrency:
		return bad("max_concurrency %d outside (0, %d]", g.MaxConcurrency, c.MaxConcurrency)
	}
	for _, m := range g.Models {
		if !slices.Contains(c.Models, m) {
			return bad("model %q outside the ceiling", m)
		}
	}
	return nil
}

// ValidateInferencePort refuses privileged ports and the Kata control port.
func ValidateInferencePort(port uint32) error {
	if port < MinInferencePort {
		return fmt.Errorf("%w: port %d (must be >= %d; %d is the Kata control port)", ErrChannelRefused,
			port, MinInferencePort, KataControlPort)
	}
	return nil
}

// InferenceChannelEnv is the generic environment Nexus injects into a KATA_INFERENCE step.
func InferenceChannelEnv(port uint32) (map[string]string, error) {
	if err := ValidateInferencePort(port); err != nil {
		return nil, err
	}
	return map[string]string{
		EnvVsockHostCID:       strconv.FormatUint(uint64(VsockHostCID), 10),
		EnvVsockInferencePort: strconv.FormatUint(uint64(port), 10),
	}, nil
}

// ChannelPlan says whether a sandbox gets a guest data listener.
type ChannelPlan struct {
	Mode     string // ChannelModeNone or ChannelModeSingleEndpoint
	Ceiling  InferenceCeiling
	Listener bool
}

// PlanInferenceChannel resolves the channel for an isolation request against the bootstrap
// ceilings. KATA_OFFLINE always yields ChannelModeNone and no listener; KATA_INFERENCE needs its
// named endpoint in the allowlist.
func PlanInferenceChannel(req IsolationReq, ceilings map[string]InferenceCeiling) (ChannelPlan, error) {
	switch req.Profile {
	case IsolationProfileKataOffline:
		if req.InferenceEndpoint != "" {
			return ChannelPlan{}, fmt.Errorf("%w: KATA_OFFLINE takes no inference endpoint", ErrChannelRefused)
		}
		return ChannelPlan{Mode: ChannelModeNone}, nil
	case IsolationProfileKataInference:
		c, ok := ceilings[req.InferenceEndpoint]
		if !ok || req.InferenceEndpoint == "" {
			return ChannelPlan{}, fmt.Errorf("%w: endpoint %q is not allowlisted", ErrChannelRefused, req.InferenceEndpoint)
		}
		c.Name = req.InferenceEndpoint
		if err := c.Validate(); err != nil {
			return ChannelPlan{}, err
		}
		return ChannelPlan{Mode: ChannelModeSingleEndpoint, Ceiling: c, Listener: true}, nil
	}
	return ChannelPlan{}, fmt.Errorf("%w: unknown isolation profile %d", ErrChannelRefused, req.Profile)
}

// ChannelGrantStore persists grants. Check with released=false is the admission/start gate;
// released=true additionally requires the CAS release fence to have committed for that exact
// generation (every connection and request use).
type ChannelGrantStore interface {
	CreateChannelGrant(ctx context.Context, g ChannelGrant) error
	CheckChannelGrant(ctx context.Context, memberJobID, gen string, attempt int, released bool) (ChannelGrant, error)
	ConsumeChannelGrant(ctx context.Context, memberJobID, gen string, attempt, tokens int) error
	RevokeChannelGrant(ctx context.Context, memberJobID, gen string, attempt int, reason string) error
}
