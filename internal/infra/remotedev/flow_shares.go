// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	flowv1 "github.com/Work-Fort/Proto/gen/go/workfort/flow/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// FlowSharesConfig configures how Flow is told of shared devices.
type FlowSharesConfig struct {
	// URL is Flow's base URL; events go to POST <URL>/v1/resource-share-events.
	URL string
	// CAFile pins the issuer of Flow's certificate.
	CAFile string
	// CertFile and KeyFile are Nexus's client certificate, reloaded when renewed.
	CertFile string
	KeyFile  string
	// TokenFile holds a bearer token for Nexus's service identity, read on every
	// call.
	TokenFile string
	Timeout   time.Duration
}

// FlowShares implements domain.RemoteDeviceShareNotifier with Flow.
type FlowShares struct {
	url       string
	tokenFile string
	client    *http.Client
}

var _ domain.RemoteDeviceShareNotifier = (*FlowShares)(nil)

// NewFlowShares returns a notifier for cfg, or nil, nil when cfg.URL is empty.
func NewFlowShares(cfg FlowSharesConfig) (*FlowShares, error) {
	u := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if u == "" {
		return nil, nil
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("flow.url %q: an http or https URL", cfg.URL)
	}
	tlsCfg, err := auth.ServiceClientTLS(cfg.CAFile, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("flow: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	return &FlowShares{url: u + "/v1/resource-share-events", tokenFile: strings.TrimSpace(cfg.TokenFile), client: &http.Client{
		Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// NotifyRemoteDeviceShare implements domain.RemoteDeviceShareNotifier. What Flow
// did with the event (delivered, queued, coalesced, suppressed for an ephemeral
// worker, ignored) is Flow's decision, so every 2xx is a success.
func (f *FlowShares) NotifyRemoteDeviceShare(ctx context.Context, ev domain.RemoteDeviceShareEvent) error {
	msg := &flowv1.CreateResourceShareEventRequest{
		Action: ev.Action, ResourceKind: ev.Kind, ResourceId: ev.DeviceID, RecipientAgentId: ev.Recipient,
		Sharer: ev.Sharer, Scope: ev.Scope, Version: ev.Version, OnlineOnly: ev.Action == domain.RemoteDeviceShareRevoked,
	}
	if ev.ExpiresAt != nil {
		msg.ExpiresAt = timestamppb.New(*ev.ExpiresAt)
	}
	body, err := wire.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if f.tokenFile != "" {
		tok, err := os.ReadFile(f.tokenFile)
		if err != nil {
			return fmt.Errorf("flow: read token file: %w", err)
		}
		if t := strings.TrimSpace(string(tok)); t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("flow: %w: %w", domain.ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return nil
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return fmt.Errorf("flow answered %d: %w", resp.StatusCode, domain.ErrUnavailable)
	}
	return fmt.Errorf("flow answered %d", resp.StatusCode)
}
