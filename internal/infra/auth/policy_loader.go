// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultPolicyPollInterval = 60 * time.Second
	maxPolicyBytes            = 2 << 20
)

// PolicyLoaderConfig configures live HTTP(S) polling + local file/cache fallback for HuJSON policy.
type PolicyLoaderConfig struct {
	PolicyURL    string
	PolicyFile   string
	CacheFile    string
	PollInterval time.Duration
	HTTPClient   *http.Client
	Logger       *slog.Logger
}

// PolicyHolder maintains the currently active PolicyEngine, polling PolicyURL and falling back to
// CacheFile or PolicyFile if upstream is unreachable.
type PolicyHolder struct {
	cfg     PolicyLoaderConfig
	current atomic.Pointer[PolicyEngine]
}

// NewPolicyHolder loads the initial policy from PolicyURL (caching on success) or falls back to
// CacheFile / PolicyFile. If all configured sources fail to yield a valid policy, it returns an error.
func NewPolicyHolder(ctx context.Context, cfg PolicyLoaderConfig) (*PolicyHolder, error) {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPolicyPollInterval
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	h := &PolicyHolder{cfg: cfg}

	var fetchErr error
	if urlStr := strings.TrimSpace(cfg.PolicyURL); urlStr != "" {
		if err := h.RefreshOnce(ctx); err == nil {
			return h, nil
		} else {
			fetchErr = err
		}
	}

	// Fall back to local cache file, then local static policy file.
	for _, path := range []string{strings.TrimSpace(cfg.CacheFile), strings.TrimSpace(cfg.PolicyFile)} {
		if path == "" {
			continue
		}
		pe, err := LoadPolicyFile(path)
		if err == nil {
			h.current.Store(pe)
			if fetchErr != nil && cfg.Logger != nil {
				cfg.Logger.Warn("auth policy fetch failed; loaded cached/local policy", "url", cfg.PolicyURL, "fallback", path, "err", fetchErr)
			}
			return h, nil
		}
	}

	if fetchErr != nil {
		return nil, fmt.Errorf("load auth policy from %q: %w", cfg.PolicyURL, fetchErr)
	}
	if strings.TrimSpace(cfg.PolicyFile) != "" {
		return nil, fmt.Errorf("load auth policy file %q: not found or invalid", cfg.PolicyFile)
	}
	return h, nil
}

// Engine returns the currently active PolicyEngine (or nil if none loaded).
func (h *PolicyHolder) Engine() *PolicyEngine {
	if h == nil {
		return nil
	}
	return h.current.Load()
}

// RefreshOnce fetches PolicyURL, parses it, atomically writes CacheFile if configured, and swaps
// the active PolicyEngine. On failure, any existing active PolicyEngine remains untouched.
func (h *PolicyHolder) RefreshOnce(ctx context.Context) error {
	urlStr := strings.TrimSpace(h.cfg.PolicyURL)
	if urlStr == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return fmt.Errorf("build policy request: %w", err)
	}
	resp, err := h.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch policy: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch policy: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes))
	if err != nil {
		return fmt.Errorf("read policy response: %w", err)
	}
	pe, err := ParsePolicy(raw)
	if err != nil {
		return fmt.Errorf("parse fetched policy: %w", err)
	}
	if cachePath := strings.TrimSpace(h.cfg.CacheFile); cachePath != "" {
		if err := writePolicyCache(cachePath, raw); err != nil && h.cfg.Logger != nil {
			h.cfg.Logger.Warn("failed to update policy cache file", "path", cachePath, "err", err)
		}
	}
	h.current.Store(pe)
	return nil
}

// Start periodically refreshes PolicyURL until ctx is cancelled, keeping the last good engine on error.
func (h *PolicyHolder) Start(ctx context.Context) {
	if h == nil || strings.TrimSpace(h.cfg.PolicyURL) == "" {
		return
	}
	ticker := time.NewTicker(h.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := h.RefreshOnce(rCtx); err != nil && h.cfg.Logger != nil {
				h.cfg.Logger.Warn("auth policy refresh failed; keeping previous policy", "url", h.cfg.PolicyURL, "err", err)
			}
			cancel()
		}
	}
}

func writePolicyCache(cachePath string, raw []byte) error {
	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".policy-cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, cachePath)
}
