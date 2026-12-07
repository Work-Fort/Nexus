// Package gufo is the HTTP adapter for the model server: its health and its /props.
package gufo

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Client implements domain.ModelServer.
type Client struct {
	base, healthPath string
	http             *http.Client
}

var _ domain.ModelServer = (*Client)(nil)

// New returns a client for the server at base. Proxies are never used.
func New(base, healthPath string) *Client {
	return NewWith(base, healthPath, &http.Transport{Proxy: nil, MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 10 * time.Second})
}

// NewWith is New with the transport given: the daemon passes one that resolves host names
// through the system's resolver.
func NewWith(base, healthPath string, tr http.RoundTripper) *Client {
	return &Client{base: strings.TrimRight(base, "/"), healthPath: healthPath, http: &http.Client{Transport: tr, Timeout: 15 * time.Second}}
}

func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return b, resp.StatusCode, err
}

func (c *Client) Healthy(ctx context.Context) bool { return c.HealthyAt(ctx, c.healthPath) }

// HealthyAt asks a health path of the same address: 200 is ready, anything else (503 while
// a model loads) or no answer is not.
func (c *Client) HealthyAt(ctx context.Context, path string) bool {
	_, code, err := c.get(ctx, path, 4096)
	return err == nil && code == http.StatusOK
}

var modelIDRE = regexp.MustCompile(`^[A-Za-z0-9_./:@+-][A-Za-z0-9_.:/@+ -]{0,199}$`)

// Models reads the ids of the served models from /v1/models. Ids that are not plain text
// are left out, and at most 16 are returned.
func (c *Client) Models(ctx context.Context) ([]string, error) {
	b, code, err := c.get(ctx, "/v1/models", 1<<20)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, errors.New("models: unexpected status " + strconv.Itoa(code))
	}
	var doc struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, errors.New("models: not JSON")
	}
	var out []string
	for _, m := range doc.Data {
		if modelIDRE.MatchString(m.ID) && len(out) < 16 {
			out = append(out, m.ID)
		}
	}
	return out, nil
}

// Props reads the slot count and the context size. Only those fields are decoded; the rest
// of the answer (which holds a long chat template) is skipped.
func (c *Client) Props(ctx context.Context) (domain.Props, error) {
	b, code, err := c.get(ctx, "/props", 2<<20)
	if err != nil {
		return domain.Props{}, err
	}
	if code != http.StatusOK {
		return domain.Props{}, errors.New("props: unexpected status")
	}
	var doc struct {
		TotalSlots int    `json:"total_slots"`
		BuildInfo  string `json:"build_info"`
		Defaults   struct {
			NCtx int `json:"n_ctx"`
		} `json:"default_generation_settings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return domain.Props{}, errors.New("props: not JSON")
	}
	p := domain.Props{TotalSlots: doc.TotalSlots, NCtx: doc.Defaults.NCtx}
	if domain.IDLike(doc.BuildInfo) {
		p.BuildInfo = doc.BuildInfo
	}
	return p, nil
}
