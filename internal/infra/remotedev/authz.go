// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// CapabilityDeviceUse is the capability checked for a lease.
const CapabilityDeviceUse = "device:use"

// HiveAuthzConfig configures the external authorization check.
type HiveAuthzConfig struct {
	// URL is the authorizer's base URL; the check is POST <URL>/v1/authz/check.
	URL string
	// CAFile pins the authorizer's certificate issuer.
	CAFile string
	// CertFile and KeyFile are Nexus's client certificate.
	CertFile string
	KeyFile  string
	// TokenFile holds a bearer token for Nexus's service identity; it is read
	// on every check so a rotated token takes effect at once.
	TokenFile string
	Timeout   time.Duration
}

// HiveAuthz implements domain.RemoteDeviceAuthzChecker over HTTP.
type HiveAuthz struct {
	url       string
	tokenFile string
	client    *http.Client
}

var _ domain.RemoteDeviceAuthzChecker = (*HiveAuthz)(nil)

// NewHiveAuthz returns a checker for cfg, or nil, nil when cfg.URL is empty
// (the local trusted mode).
func NewHiveAuthz(cfg HiveAuthzConfig) (*HiveAuthz, error) {
	u := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if u == "" {
		return nil, nil
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("authz.hive_url %q: an http or https URL", cfg.URL)
	}
	tlsCfg, err := authzTLS(cfg)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	return &HiveAuthz{url: u + "/v1/authz/check", tokenFile: strings.TrimSpace(cfg.TokenFile), client: &http.Client{Transport: tr, Timeout: timeout}}, nil
}

func authzTLS(cfg HiveAuthzConfig) (*tls.Config, error) {
	out, err := auth.ServiceClientTLS(cfg.CAFile, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("authz: %w", err)
	}
	return out, nil
}

// ReasonOwnerLend is Hive's reason for an allowed owner-lend check.
const ReasonOwnerLend = "owner_lend"

// CheckDeviceUse implements domain.RemoteDeviceAuthzChecker. A non-2xx answer
// is a denial.
func (h *HiveAuthz) CheckDeviceUse(ctx context.Context, req domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	if req.SessionGrants != nil && (req.Principal == "" || req.OwnerLend) {
		return false, "a session-grant check needs a principal and is no owner-lend", nil
	}
	creq := &hivev1.CheckAuthzRequest{
		Capability: CapabilityDeviceUse,
		Principal:  req.Principal,
		Resource:   &hivev1.AuthzResource{Type: "device", Kind: req.Kind, Serial: req.Serial, Owner: req.Owner},
		OwnerLend:  req.OwnerLend,
	}
	if g := req.SessionGrants; g != nil {
		// Present also when it is empty: an absent list is a standing check.
		creq.SessionGrants = &hivev1.SessionDeviceGrants{AgentIds: g.AgentIDs, TeamIds: g.TeamIDs}
	}
	body, err := wire.Marshal(creq)
	if err != nil {
		return false, "", err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return false, "", err
	}
	hreq.Header.Set("Content-Type", "application/json")
	switch {
	case req.Principal == "" && strings.TrimSpace(req.CallerAuthorization) != "":
		// no principal: the authorizer checks the caller itself
		hreq.Header.Set("Authorization", req.CallerAuthorization)
	case h.tokenFile != "":
		tok, err := os.ReadFile(h.tokenFile)
		if err != nil {
			return false, "", fmt.Errorf("authz: read token file: %w", err)
		}
		if t := strings.TrimSpace(string(tok)); t != "" {
			hreq.Header.Set("Authorization", "Bearer "+t)
		}
	}
	resp, err := h.client.Do(hreq)
	if err != nil {
		return false, "", fmt.Errorf("authz check: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	// The answer is Hive's CheckAuthzResponse, read with the generated type.
	// An answer that isn't one reads as a denial.
	var out hivev1.CheckAuthzResponse
	if err := wire.Unmarshal(raw, &out); err != nil {
		out.Reset()
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		reason := out.GetReason()
		if reason == "" {
			reason = fmt.Sprintf("authorizer answered %d", resp.StatusCode)
		}
		return false, reason, nil
	}
	reason := out.GetReason()
	if !out.GetAllowed() && reason == "" {
		reason = "not allowed"
	}
	if req.OwnerLend && out.GetAllowed() && reason != ReasonOwnerLend {
		// An older Hive ignores owner_lend and answers another question
		// ("owner", "granted_agent"): only "owner_lend" accepts an owner-lend.
		return false, fmt.Sprintf("authorizer did not answer the owner-lend check (reason %q)", reason), nil
	}
	if req.SessionGrants != nil && out.GetAllowed() && !domain.IsSessionGrantReason(reason) {
		// An older Hive ignores session_grants and answers from its stored ones.
		return false, fmt.Sprintf("authorizer did not answer the session-grant check (reason %q)", reason), nil
	}
	return out.GetAllowed(), reason, nil
}
