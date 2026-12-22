// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// MetadataProbe reads what config check needs from the node's own instance
// metadata service.
type MetadataProbe interface {
	// Answers reports whether the node answers instance metadata at all, and
	// whether it answers without a session token (token-less access allowed).
	Answers(ctx context.Context) (answers, tokenless bool)
}

// MetadataOptionsReader reads the instance's metadata options through the
// provider API with the pool identity; readable is false when it may not.
type MetadataOptionsReader interface {
	MetadataOptions(ctx context.Context) (opts rootdomain.InstanceMetadataOptions, readable bool)
}

// CloudMetadataProbe is the probe config check uses; a variable so tests never
// reach a real metadata service.
var CloudMetadataProbe MetadataProbe = httpMetadataProbe{base: "http://" + rootdomain.MetadataIPv4Address, timeout: 500 * time.Millisecond}

// CloudMetadataOptions is the provider reader config check uses; nil until a
// provider adapter registers one, so the options item is a warning.
var CloudMetadataOptions MetadataOptionsReader

// CloudMetadataCheck runs the instance metadata options item of cloud check on
// a node with a cloud account. It returns nil on other nodes.
func (c *Config) CloudMetadataCheck(ctx context.Context) []rootdomain.MetadataCheckResult {
	if !c.IsCloudBroker() || CloudMetadataProbe == nil {
		return nil
	}
	answers, tokenless := CloudMetadataProbe.Answers(ctx)
	var (
		opts     rootdomain.InstanceMetadataOptions
		readable bool
	)
	if answers && CloudMetadataOptions != nil {
		opts, readable = CloudMetadataOptions.MetadataOptions(ctx)
	}
	r := rootdomain.CheckInstanceMetadataOptions(answers, readable, opts)
	if answers && tokenless {
		// observed directly, whatever the provider API says
		r.Required = true
		r.Status = rootdomain.MetadataCheckFailed
		r.Detail = "the instance metadata service answers without a session token (require tokens and a response hop limit of 1)"
	}
	return []rootdomain.MetadataCheckResult{r}
}

// MetadataBlockLiveCheck reports the live metadata block as a required item:
// live lists the addresses the kernel table drops (nil reader: no helper).
func MetadataBlockLiveCheck(ctx context.Context, live func(ctx context.Context) ([]string, error)) rootdomain.MetadataCheckResult {
	wanted, err := rootdomain.MetadataBlockAddresses()
	if err != nil {
		return rootdomain.MetadataCheckResult{Name: rootdomain.MetadataBlockCheckName, Required: true, Status: rootdomain.MetadataCheckFailed, Detail: err.Error()}
	}
	if live == nil {
		return rootdomain.MetadataCheckResult{Name: rootdomain.MetadataBlockCheckName, Required: true, Status: rootdomain.MetadataCheckFailed, Detail: "the nexus-nft helper (nft-helper) is not configured, so the block cannot be installed or read"}
	}
	got, err := live(ctx)
	if err != nil {
		return rootdomain.MetadataCheckResult{Name: rootdomain.MetadataBlockCheckName, Required: true, Status: rootdomain.MetadataCheckFailed, Detail: "cannot read the live firewall table: " + err.Error()}
	}
	return rootdomain.CheckMetadataBlockInstalled(wanted, got)
}

// MetadataCheckLines renders metadata check results as config check lines: a
// failed required item carries the "error: " prefix, other failed and warning
// items the "warning: " prefix.
func MetadataCheckLines(results []rootdomain.MetadataCheckResult) []string {
	out := make([]string, 0, len(results))
	for _, r := range results {
		line := fmt.Sprintf("%s: %s (%s)", r.Name, r.Status, r.Detail)
		switch {
		case r.Status == rootdomain.MetadataCheckFailed && r.Required:
			// a failed required item fails the check
			line = "error: " + line
		case r.Status == rootdomain.MetadataCheckFailed || r.Status == rootdomain.MetadataCheckWarning:
			line = "warning: " + line
		}
		out = append(out, line)
	}
	return out
}

type httpMetadataProbe struct {
	base    string
	timeout time.Duration
}

func (p httpMetadataProbe) Answers(ctx context.Context) (bool, bool) {
	cl := &http.Client{Timeout: p.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, p.base+"/latest/api/token", nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	resp, err := cl.Do(req)
	if err != nil {
		return false, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, false
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/latest/meta-data/", nil)
	if err != nil {
		return true, false
	}
	resp, err = cl.Do(req)
	if err != nil {
		return true, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return true, resp.StatusCode == http.StatusOK
}
